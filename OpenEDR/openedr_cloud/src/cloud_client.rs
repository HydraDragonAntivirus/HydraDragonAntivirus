use std::io::Read;
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tungstenite::stream::MaybeTlsStream;
use tungstenite::{Message, WebSocket};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DetectionItem {
    pub name: String,
    pub category: String,
    pub engine: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileScanReport {
    pub file_path: String,
    pub verdict: String, // "Clean" | "Malicious" | "Suspicious" | "Unknown"
    pub detections: Vec<DetectionItem>,
    pub sha256: String,
    pub file_size: u64,
    pub scanned_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// Time spent reading + SHA-256 hashing the file before asking the cloud.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub sha256_ms: u64,
}

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UrlScanReport {
    pub target_url: String,
    pub verdict: String, // "Clean" | "Malicious"
    pub malware_probability: f64,
    pub is_malicious: bool,
    pub whitelisted: bool,
    pub blacklisted: bool,
}

#[derive(Debug, Clone)]
pub struct CloudConfig {
    pub url: String,
    pub token: String,
}

impl Default for CloudConfig {
    fn default() -> Self {
        Self::load()
    }
}

impl CloudConfig {
    pub fn load() -> Self {
        let mut url = std::env::var("OPENEDR_CLOUD_URL")
            .unwrap_or_else(|_| "wss://api.viruskov.com/ws".to_string());
        let mut token = std::env::var("OPENEDR_CLOUD_TOKEN").unwrap_or_default();

        let mut config_paths = Vec::new();
        if let Ok(exe) = std::env::current_exe() {
            if let Some(parent) = exe.parent() {
                config_paths.push(parent.join("openedr_cloud.json"));
            }
        }
        if let Ok(pf) = std::env::var("ProgramFiles") {
            config_paths.push(
                PathBuf::from(pf)
                    .join("HydraDragonAntivirus")
                    .join("OpenEDR")
                    .join("openedr_cloud.json"),
            );
        }
        if let Ok(pd) = std::env::var("ProgramData") {
            config_paths.push(
                PathBuf::from(pd)
                    .join("HydraDragon")
                    .join("openedr_cloud.json"),
            );
        }

        for path in config_paths {
            if path.is_file() {
                if let Ok(content) = std::fs::read_to_string(&path) {
                    if let Ok(v) = serde_json::from_str::<serde_json::Value>(&content) {
                        if let Some(u) = v.get("url").and_then(|x| x.as_str()) {
                            if !u.is_empty() {
                                url = u.to_string();
                            }
                        }
                        if let Some(t) = v.get("token").and_then(|x| x.as_str()) {
                            token = t.to_string();
                        }
                        break;
                    }
                }
            }
        }

        // Auto-upgrade legacy host to API tunnel endpoint
        if url == "wss://viruskov.com/ws" || url == "ws://viruskov.com/ws" {
            url = "wss://api.viruskov.com/ws".to_string();
        }

        Self { url, token }
    }
}

type WsStream = WebSocket<MaybeTlsStream<TcpStream>>;

struct CloudSession {
    socket: Option<WsStream>,
    config: CloudConfig,
    next_id: AtomicI64,
    last_failure: Option<Instant>,
}

impl CloudSession {
    fn new() -> Self {
        Self {
            socket: None,
            config: CloudConfig::load(),
            next_id: AtomicI64::new(1),
            last_failure: None,
        }
    }

    fn next_request_id(&self) -> i64 {
        self.next_id.fetch_add(1, Ordering::Relaxed)
    }

    fn ensure_connected(&mut self) -> Result<&mut WsStream, String> {
        if let Some(last_fail) = self.last_failure {
            if last_fail.elapsed() < Duration::from_secs(3) {
                return Err("Throttled after recent connection failure".to_string());
            }
        }

        if self.socket.is_some() {
            return Ok(self.socket.as_mut().unwrap());
        }

        let connect_url = &self.config.url;
        let (mut socket, _resp) = match tungstenite::connect(connect_url) {
            Ok(pair) => pair,
            Err(e) => {
                self.last_failure = Some(Instant::now());
                return Err(format!("Cloud connection failed ({}): {}", connect_url, e));
            }
        };

        // Bound every blocking read/write. `socket.read()` otherwise blocks
        // forever when the reply never arrives, and the per-request elapsed
        // checks only run *between* messages — so one lost reply would hold
        // the global CLIENT mutex (and every caller queued on it) for good.
        {
            let io_timeout = Some(Duration::from_secs(12));
            let tcp = match socket.get_ref() {
                MaybeTlsStream::Plain(s) => Some(s),
                MaybeTlsStream::Rustls(s) => Some(s.get_ref()),
                _ => None,
            };
            if let Some(tcp) = tcp {
                let _ = tcp.set_read_timeout(io_timeout);
                let _ = tcp.set_write_timeout(io_timeout);
            }
        }

        // Handshake: send hello (v3)
        let hello_msg = serde_json::json!({
            "type": "hello",
            "version": 3,
            "client": "OpenEDRCloud/1.0",
            "token": self.config.token,
        });

        if let Err(e) = socket.send(Message::Text(hello_msg.to_string().into())) {
            self.last_failure = Some(Instant::now());
            return Err(format!("Failed to send hello to cloud: {}", e));
        }

        // Wait for hello_ok
        let mut hello_ok = false;
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(5) {
            match socket.read() {
                Ok(Message::Text(txt)) => {
                    if let Ok(val) = serde_json::from_str::<serde_json::Value>(&txt) {
                        let msg_type = val.get("type").and_then(|x| x.as_str()).unwrap_or("");
                        if msg_type == "hello_ok" {
                            // Compressed uploads the server takes ("encodings"); an
                            // older server lists none and gets raw bytes.
                            let br = val
                                .get("encodings")
                                .and_then(|e| e.as_array())
                                .is_some_and(|a| a.iter().any(|x| x.as_str() == Some("br")));
                            BROTLI_UPLOAD.store(br, Ordering::Relaxed);
                            hello_ok = true;
                            break;
                        } else if msg_type == "error" {
                            let msg = val
                                .get("message")
                                .and_then(|x| x.as_str())
                                .unwrap_or("unknown error");
                            self.last_failure = Some(Instant::now());
                            return Err(format!("Cloud rejected handshake: {}", msg));
                        }
                    }
                }
                Ok(Message::Ping(p)) => {
                    let _ = socket.send(Message::Pong(p));
                }
                Ok(_) => {}
                Err(e) => {
                    self.last_failure = Some(Instant::now());
                    return Err(format!("Failed reading hello_ok from cloud: {}", e));
                }
            }
        }

        if !hello_ok {
            self.last_failure = Some(Instant::now());
            return Err("Timed out waiting for hello_ok from cloud".to_string());
        }

        self.last_failure = None;
        self.socket = Some(socket);
        Ok(self.socket.as_mut().unwrap())
    }

    /// Gives up on a request whose reply did not arrive in time. The server
    /// works through one connection's messages in order, so a reply that is
    /// still being computed would make every later request on this socket
    /// wait behind it (one slow scan turned the following ones into
    /// timeouts too). Reconnecting starts clean; unlike `drop_connection`
    /// this is not a connection failure, so no retry throttle is armed.
    fn abandon_request(&mut self) {
        self.socket = None;
    }

    fn drop_connection(&mut self) {
        self.socket = None;
        self.last_failure = Some(Instant::now());
    }
}

/// The server listed "br" in its last `hello_ok`: uploads go Brotli-compressed.
static BROTLI_UPLOAD: AtomicBool = AtomicBool::new(false);

/// Below this an upload goes raw: the saving is a few bytes.
const BROTLI_MIN_UPLOAD_BYTES: usize = 1024;

/// Returns true if the payload starts with an already-compressed or
/// high-entropy container magic so we don't burn endpoint CPU trying to Brotli it.
fn is_already_compressed_magic(data: &[u8]) -> bool {
    data.starts_with(b"PK\x03\x04")
        || data.starts_with(b"7z\xBC\xAF\x27\x1C")
        || data.starts_with(b"Rar!\x1A\x07")
        || data.starts_with(&[0x1F, 0x8B])
        || data.starts_with(b"\xFD7zXZ\x00")
        || data.starts_with(&[0x28, 0xB5, 0x2F, 0xFD])
        || data.starts_with(b"MSCF")
        || data.starts_with(b"\x89PNG\r\n\x1A\n")
        || data.starts_with(&[0xFF, 0xD8, 0xFF])
}

/// The bytes to put on the wire for an upload: Brotli-compressed when the server
/// takes it and it comes out smaller (the server rejects a `csize` >= `size`);
/// otherwise `None` and the raw bytes go.
fn pack_upload(data: &[u8]) -> Option<Vec<u8>> {
    if !BROTLI_UPLOAD.load(Ordering::Relaxed)
        || data.len() < BROTLI_MIN_UPLOAD_BYTES
        || is_already_compressed_magic(data)
    {
        return None;
    }
    // Adaptive fast Brotli: much lower endpoint CPU than quality 5 while still shrinking PEs/scripts.
    let (quality, lgwin) = if data.len() > 4 * 1024 * 1024 {
        (1, 18)
    } else {
        (2, 20)
    };
    let params = brotli::enc::BrotliEncoderParams {
        quality,
        lgwin,
        ..Default::default()
    };
    let mut out = Vec::with_capacity(data.len() / 2);
    brotli::BrotliCompress(&mut &data[..], &mut out, &params).ok()?;
    (out.len() < data.len()).then_some(out)
}

/// The `scan` request, announcing the Brotli encoding when the upload is `packed`.
fn scan_request(mut req: serde_json::Value, packed: Option<&Vec<u8>>) -> serde_json::Value {
    if let (Some(p), Some(o)) = (packed, req.as_object_mut()) {
        o.insert("encoding".into(), serde_json::json!("br"));
        o.insert("csize".into(), serde_json::json!(p.len()));
    }
    req
}

/// Server `MAX_WS_MESSAGE` is 1 MiB (`scan_server.rs`); send uploads in 256 KiB binary frames.
const WS_UPLOAD_CHUNK_BYTES: usize = 256 * 1024;

fn send_binary_chunked(socket: &mut WsStream, data: &[u8]) -> Result<(), tungstenite::Error> {
    for chunk in data.chunks(WS_UPLOAD_CHUNK_BYTES) {
        socket.send(Message::Binary(chunk.to_vec().into()))?;
    }
    Ok(())
}

fn set_socket_timeouts(socket: &WsStream, timeout: Duration) {
    let io_timeout = Some(timeout);
    let tcp = match socket.get_ref() {
        MaybeTlsStream::Plain(s) => Some(s),
        MaybeTlsStream::Rustls(s) => Some(s.get_ref()),
        _ => None,
    };
    if let Some(tcp) = tcp {
        let _ = tcp.set_read_timeout(io_timeout);
        let _ = tcp.set_write_timeout(io_timeout);
    }
}

fn is_timeout_ws_error(e: &tungstenite::Error) -> bool {
    matches!(
        e,
        tungstenite::Error::Io(io_err)
            if matches!(
                io_err.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            )
    )
}

fn upload_timeout_for_size(size_bytes: u64) -> Duration {
    let extra_secs = (size_bytes / (1024 * 1024)).min(120);
    Duration::from_secs(60 + extra_secs)
}

const CLIENT_POOL_SIZE: usize = 8;
const MAX_CLOUD_UPLOAD_BYTES: u64 = 100 * 1024 * 1024;
const LARGE_UPLOAD_BUFFER_RESET_BYTES: u64 = 4 * 1024 * 1024;
const SERIALIZE_UPLOAD_THRESHOLD_BYTES: u64 = 16 * 1024 * 1024;
static LARGE_UPLOAD_MUTEX: Mutex<()> = Mutex::new(());
static CLIENT_POOL: [Mutex<Option<CloudSession>>; CLIENT_POOL_SIZE] = [
    Mutex::new(None),
    Mutex::new(None),
    Mutex::new(None),
    Mutex::new(None),
    Mutex::new(None),
    Mutex::new(None),
    Mutex::new(None),
    Mutex::new(None),
];
static NEXT_CLIENT_SLOT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

fn with_client<F, R>(f: F) -> R
where
    F: FnOnce(&mut CloudSession) -> R,
{
    let start = NEXT_CLIENT_SLOT.fetch_add(1, Ordering::Relaxed) % CLIENT_POOL_SIZE;
    for offset in 0..CLIENT_POOL_SIZE {
        let idx = (start + offset) % CLIENT_POOL_SIZE;
        if let Ok(mut guard) = CLIENT_POOL[idx].try_lock() {
            if guard.is_none() {
                *guard = Some(CloudSession::new());
            }
            return f(guard.as_mut().unwrap());
        }
    }
    let mut guard = CLIENT_POOL[start]
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if guard.is_none() {
        *guard = Some(CloudSession::new());
    }
    f(guard.as_mut().unwrap())
}

/// Pooled sessions for firewall/intel lookups so concurrent firewall checks
/// do not serialize behind a single socket while remaining independent of `CLIENT_POOL`.
const INTEL_POOL_SIZE: usize = 4;
static INTEL_POOL: [Mutex<Option<CloudSession>>; INTEL_POOL_SIZE] = [
    Mutex::new(None),
    Mutex::new(None),
    Mutex::new(None),
    Mutex::new(None),
];
static NEXT_INTEL_SLOT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

fn with_intel_client<F, R>(f: F) -> R
where
    F: FnOnce(&mut CloudSession) -> R,
{
    let start = NEXT_INTEL_SLOT.fetch_add(1, Ordering::Relaxed) % INTEL_POOL_SIZE;
    for offset in 0..INTEL_POOL_SIZE {
        let idx = (start + offset) % INTEL_POOL_SIZE;
        if let Ok(mut guard) = INTEL_POOL[idx].try_lock() {
            if guard.is_none() {
                *guard = Some(CloudSession::new());
            }
            return f(guard.as_mut().unwrap());
        }
    }
    let mut guard = INTEL_POOL[start]
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if guard.is_none() {
        *guard = Some(CloudSession::new());
    }
    f(guard.as_mut().unwrap())
}

/// Lightweight reputation lookup of a firewall target (IP address or
/// certificate SHA-1) via the cloud `intel` message. `Some(malicious)` when
/// the cloud answered, `None` when it could not be asked (offline, timeout,
/// or a server without `intel` support).
pub fn check_intel(target: &str) -> Option<bool> {
    with_intel_client(|session| {
        let req_id = session.next_request_id();
        let socket = session.ensure_connected().ok()?;
        set_socket_timeouts(socket, Duration::from_secs(5));

        let req = serde_json::json!({ "type": "intel", "id": req_id, "url": target });
        if socket.send(Message::Text(req.to_string().into())).is_err() {
            session.drop_connection();
            return None;
        }

        let start = Instant::now();
        loop {
            if start.elapsed() > Duration::from_secs(5) {
                // Abandon cleanly so a single slow lookup doesn't arm the 3s reconnect throttle.
                session.abandon_request();
                return None;
            }
            let msg = match socket.read() {
                Ok(m) => m,
                Err(e) => {
                    if is_timeout_ws_error(&e) {
                        session.abandon_request();
                    } else {
                        session.drop_connection();
                    }
                    return None;
                }
            };
            match msg {
                Message::Text(txt) => {
                    let Ok(val) = serde_json::from_str::<serde_json::Value>(&txt) else {
                        continue;
                    };
                    if val.get("id").and_then(|x| x.as_i64()) != Some(req_id) {
                        continue;
                    }
                    return match val.get("type").and_then(|x| x.as_str()) {
                        Some("intel_result") => Some(
                            val.get("result")
                                .and_then(|r| r.get("malicious"))
                                .and_then(|m| m.as_bool())
                                .unwrap_or(false),
                        ),
                        // "error": unsupported by this server, or a bad target.
                        _ => None,
                    };
                }
                Message::Ping(p) => {
                    let _ = socket.send(Message::Pong(p));
                }
                _ => {}
            }
        }
    })
}

/// Fetches configured `monitored_sites` from the cloud firewall rule set over `INTEL_POOL`.
pub fn get_firewall_monitored_sites() -> String {
    with_intel_client(|session| {
        let req_id = session.next_request_id();
        let Ok(socket) = session.ensure_connected() else {
            return "[]".to_string();
        };
        set_socket_timeouts(socket, Duration::from_secs(5));

        let req = serde_json::json!({ "type": "get_firewall_monitored_sites", "id": req_id });
        if socket.send(Message::Text(req.to_string().into())).is_err() {
            session.drop_connection();
            return "[]".to_string();
        }

        let start = Instant::now();
        loop {
            if start.elapsed() > Duration::from_secs(5) {
                session.abandon_request();
                return "[]".to_string();
            }
            let msg = match socket.read() {
                Ok(m) => m,
                Err(e) => {
                    if is_timeout_ws_error(&e) {
                        session.abandon_request();
                    } else {
                        session.drop_connection();
                    }
                    return "[]".to_string();
                }
            };
            match msg {
                Message::Text(txt) => {
                    let Ok(val) = serde_json::from_str::<serde_json::Value>(&txt) else {
                        continue;
                    };
                    if val.get("id").and_then(|x| x.as_i64()) != Some(req_id) {
                        continue;
                    }
                    if val.get("type").and_then(|x| x.as_str())
                        == Some("firewall_monitored_sites_result")
                    {
                        return val
                            .get("sites")
                            .map(|s| s.to_string())
                            .unwrap_or_else(|| "[]".to_string());
                    }
                    return "[]".to_string();
                }
                Message::Ping(p) => {
                    let _ = socket.send(Message::Pong(p));
                }
                _ => {}
            }
        }
    })
}

/// Evaluates one client packet or HTTP proxy transaction against cloud firewall rules.
pub fn check_firewall(packet_json: &str) -> String {
    let Ok(packet_val) = serde_json::from_str::<serde_json::Value>(packet_json) else {
        return r#"{"matched":false}"#.to_string();
    };
    with_intel_client(|session| {
        let req_id = session.next_request_id();
        let Ok(socket) = session.ensure_connected() else {
            return r#"{"matched":false}"#.to_string();
        };
        set_socket_timeouts(socket, Duration::from_secs(5));

        let req =
            serde_json::json!({ "type": "check_firewall", "id": req_id, "packet": packet_val });
        if socket.send(Message::Text(req.to_string().into())).is_err() {
            session.drop_connection();
            return r#"{"matched":false}"#.to_string();
        }

        let start = Instant::now();
        loop {
            if start.elapsed() > Duration::from_secs(5) {
                session.abandon_request();
                return r#"{"matched":false}"#.to_string();
            }
            let msg = match socket.read() {
                Ok(m) => m,
                Err(e) => {
                    if is_timeout_ws_error(&e) {
                        session.abandon_request();
                    } else {
                        session.drop_connection();
                    }
                    return r#"{"matched":false}"#.to_string();
                }
            };
            match msg {
                Message::Text(txt) => {
                    let Ok(val) = serde_json::from_str::<serde_json::Value>(&txt) else {
                        continue;
                    };
                    if val.get("id").and_then(|x| x.as_i64()) != Some(req_id) {
                        continue;
                    }
                    if val.get("type").and_then(|x| x.as_str()) == Some("firewall_result") {
                        return val.get("result").unwrap_or(&val).to_string();
                    }
                    return r#"{"matched":false}"#.to_string();
                }
                Message::Ping(p) => {
                    let _ = socket.send(Message::Pong(p));
                }
                _ => {}
            }
        }
    })
}

/// Computes SHA256 hex string for a given reader.
pub fn compute_sha256<R: Read>(mut reader: R) -> std::io::Result<(String, u64)> {
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    let mut total_bytes = 0u64;

    loop {
        let n = reader.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        hasher.update(&buffer[..n]);
        total_bytes += n as u64;
    }

    let hash = hasher.finalize();
    Ok((hex::encode(hash), total_bytes))
}

fn parse_result_verdict(val: &serde_json::Value) -> (String, Vec<DetectionItem>) {
    let mut raw_verdict = val.get("verdict").and_then(|v| v.as_str()).unwrap_or("");
    if raw_verdict.is_empty() {
        if let Some(av) = val.get("antivirus") {
            raw_verdict = av.get("verdict").and_then(|v| v.as_str()).unwrap_or("");
        }
    }

    let title_verdict = match raw_verdict.to_ascii_lowercase().as_str() {
        "malicious" => "Malicious",
        "clean" | "possible_clean" => "Clean",
        "suspicious" => "Suspicious",
        _ => "Unknown",
    };

    let mut detections = Vec::new();
    if title_verdict == "Malicious" || title_verdict == "Suspicious" {
        let mut threat_name = None;
        if let Some(t) = val.get("threat") {
            threat_name = t.get("name").and_then(|n| n.as_str());
        }
        if threat_name.is_none() {
            if let Some(r) = val.get("rule") {
                threat_name = r.get("name").and_then(|n| n.as_str());
            }
        }
        if threat_name.is_none() {
            if let Some(av) = val.get("antivirus") {
                threat_name = av.get("detail").and_then(|d| d.as_str());
            }
        }
        if threat_name.is_none() {
            if let Some(dets) = val.get("detections").and_then(|d| d.as_array()) {
                threat_name = dets
                    .first()
                    .and_then(|d| d.get("name"))
                    .and_then(|n| n.as_str());
            }
        }

        let name = threat_name
            .unwrap_or(if title_verdict == "Malicious" {
                "Malware.CloudDetection"
            } else {
                "Suspicious.CloudDetection"
            })
            .to_string();

        detections.push(DetectionItem {
            name,
            category: "cloud".to_string(),
            engine: "viruskov".to_string(),
        });
    }

    (title_verdict.to_string(), detections)
}

fn gone_report(path_str: &str) -> FileScanReport {
    FileScanReport {
        file_path: path_str.to_string(),
        verdict: "Error(gone)".to_string(),
        detections: Vec::new(),
        sha256: String::new(),
        file_size: 0,
        scanned_at: chrono_now_iso(),
        sha256_ms: 0,
        note: Some("File not found or unreadable".to_string()),
    }
}

fn hash_file_on_disk(path: &Path, path_str: &str) -> Result<(String, u64, u64), FileScanReport> {
    let file = std::fs::File::open(path).map_err(|_| gone_report(path_str))?;
    let t_sha256 = Instant::now();
    match compute_sha256(file) {
        Ok((hex, sz)) => Ok((hex, sz, t_sha256.elapsed().as_millis() as u64)),
        Err(_) => Err(FileScanReport {
            file_path: path_str.to_string(),
            verdict: "Error(locked_or_gone)".to_string(),
            detections: Vec::new(),
            sha256: String::new(),
            file_size: 0,
            scanned_at: chrono_now_iso(),
            sha256_ms: t_sha256.elapsed().as_millis() as u64,
            note: Some("Failed to read file contents for hashing".to_string()),
        }),
    }
}

/// Scans a file on disk via viruskov.com cloud WebSocket.
pub fn scan_file(path: &Path) -> FileScanReport {
    scan_file_with_hash(path, None)
}

/// Scans a file on disk via viruskov.com cloud WebSocket, reusing a
/// caller-computed `(sha256_hex, file_size)` when disk metadata confirms the
/// size matches so the file is not read and hashed twice.
pub fn scan_file_with_hash(path: &Path, precomputed: Option<(&str, u64)>) -> FileScanReport {
    let path_str = path.to_string_lossy().to_string();
    let precomputed_valid = precomputed.and_then(|(hex, sz)| {
        (hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()))
            .then(|| (hex.to_ascii_lowercase(), sz))
    });

    let (sha256_hex, file_size, sha256_ms) = if let Some((hex, expected_size)) = precomputed_valid {
        let meta = match std::fs::metadata(path) {
            Ok(m) => m,
            Err(_) => return gone_report(&path_str),
        };
        if meta.len() == expected_size {
            (hex, expected_size, 0u64)
        } else {
            match hash_file_on_disk(path, &path_str) {
                Ok(v) => v,
                Err(rep) => return rep,
            }
        }
    } else {
        match hash_file_on_disk(path, &path_str) {
            Ok(v) => v,
            Err(rep) => return rep,
        }
    };

    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "sample.bin".to_string());

    let res = with_client(|session| {
        let req_id = session.next_request_id();

        let socket = match session.ensure_connected() {
            Ok(s) => s,
            Err(e) => return Err(e),
        };

        // 1. Send check
        let check_req = serde_json::json!({
            "type": "check",
            "items": [
                {
                    "id": req_id,
                    "sha256": sha256_hex,
                    "name": file_name,
                    "size": file_size,
                    "path": path_str,
                    "rescan": false
                }
            ]
        });

        if let Err(e) = socket.send(Message::Text(check_req.to_string().into())) {
            session.drop_connection();
            return Err(format!("Socket write error: {}", e));
        }

        // Wait for result or need_upload (extend timeout proportionally up to
        // 120 s for uploads up to 100 MB).
        let mut start = Instant::now();
        let mut timeout = Duration::from_secs(15);
        set_socket_timeouts(socket, Duration::from_secs(15));
        let mut sent_large_upload = false;
        // Read and packed at `need_upload`: the `scan` request announces the encoding.
        let mut upload: Option<(Vec<u8>, Option<Vec<u8>>)> = None;
        loop {
            if start.elapsed() > timeout {
                session.abandon_request();
                return Err("Cloud query timed out".to_string());
            }

            let msg = match socket.read() {
                Ok(m) => m,
                Err(e) => {
                    if is_timeout_ws_error(&e) {
                        session.abandon_request();
                    } else {
                        session.drop_connection();
                    }
                    return Err(format!("Socket read error: {}", e));
                }
            };

            match msg {
                Message::Text(txt) => {
                    let val: serde_json::Value = match serde_json::from_str(&txt) {
                        Ok(v) => v,
                        Err(_) => continue,
                    };

                    let msg_id = val.get("id").and_then(|x| x.as_i64()).unwrap_or(0);
                    let msg_type = val.get("type").and_then(|x| x.as_str()).unwrap_or("");

                    if msg_id == req_id {
                        if msg_type == "result" {
                            if sent_large_upload {
                                session.abandon_request();
                            }
                            let (verdict, detections) = parse_result_verdict(&val);
                            return Ok((verdict, detections));
                        } else if msg_type == "need_upload" {
                            if file_size > MAX_CLOUD_UPLOAD_BYTES {
                                return Ok(("Unknown".to_string(), Vec::new()));
                            }
                            let file_bytes = match std::fs::read(path) {
                                Ok(b) => b,
                                Err(e) => {
                                    session.abandon_request();
                                    return Err(format!("Failed reading file for upload: {}", e));
                                }
                            };
                            // Changed since it was hashed: the server would refuse the
                            // size; the next scan asks again.
                            if file_bytes.len() as u64 != file_size {
                                session.abandon_request();
                                return Err("File changed while it was being scanned".to_string());
                            }
                            let packed = pack_upload(&file_bytes);
                            // Upload file
                            // `path`: the full local path, so the server scans the
                            // upload under it (path-scoped rules such as the
                            // hosts-file PUM rule only match that file).
                            let scan_req = scan_request(
                                serde_json::json!({
                                    "type": "scan",
                                    "id": req_id,
                                    "sha256": sha256_hex,
                                    "name": file_name,
                                    "size": file_size,
                                    "path": path_str
                                }),
                                packed.as_ref(),
                            );
                            upload = Some((file_bytes, packed));
                            start = Instant::now();
                            timeout = upload_timeout_for_size(file_size);
                            set_socket_timeouts(socket, timeout);
                            if let Err(e) = socket.send(Message::Text(scan_req.to_string().into()))
                            {
                                session.drop_connection();
                                return Err(format!("Upload request error: {}", e));
                            }
                        } else if msg_type == "send_file" {
                            if file_size > MAX_CLOUD_UPLOAD_BYTES {
                                session.abandon_request();
                                return Ok(("Unknown".to_string(), Vec::new()));
                            }
                            let _large_guard = if file_size > SERIALIZE_UPLOAD_THRESHOLD_BYTES {
                                Some(
                                    LARGE_UPLOAD_MUTEX
                                        .lock()
                                        .unwrap_or_else(|poisoned| poisoned.into_inner()),
                                )
                            } else {
                                None
                            };
                            start = Instant::now();
                            timeout = upload_timeout_for_size(file_size);
                            set_socket_timeouts(socket, timeout);
                            let Some((file_bytes, packed)) = upload.take() else {
                                session.abandon_request();
                                return Err("send_file before need_upload".to_string());
                            };
                            let wire = packed.unwrap_or(file_bytes);
                            if wire.len() as u64 > LARGE_UPLOAD_BUFFER_RESET_BYTES {
                                sent_large_upload = true;
                            }
                            if let Err(e) = send_binary_chunked(socket, &wire) {
                                session.drop_connection();
                                return Err(format!("File upload binary error: {}", e));
                            }
                        } else if msg_type == "error" {
                            if sent_large_upload {
                                session.abandon_request();
                            }
                            let err_msg = val
                                .get("message")
                                .and_then(|m| m.as_str())
                                .unwrap_or("cloud error");
                            let err_lower = err_msg.to_ascii_lowercase();
                            if err_lower.contains("file too large")
                                || err_lower.contains("upload limit")
                            {
                                return Ok(("Unknown".to_string(), Vec::new()));
                            }
                            return Err(err_msg.to_string());
                        }
                    }
                }
                Message::Ping(p) => {
                    if start.elapsed() > timeout {
                        session.abandon_request();
                        return Err("Cloud query timed out".to_string());
                    }
                    let _ = socket.send(Message::Pong(p));
                }
                _ => {}
            }
        }
    });

    match res {
        Ok((verdict, detections)) => FileScanReport {
            file_path: path_str,
            verdict,
            detections,
            sha256: sha256_hex,
            file_size,
            scanned_at: chrono_now_iso(),
            sha256_ms,
            note: None,
        },
        // No answer (connection error, timeout, cloud error): "Deferred", not
        // "Unknown". The server's own "unknown" is an answer ("looked, cannot
        // tell"); the agent retries only a deferred scan, and with both called
        // "Unknown" it re-asked every file the server had already answered.
        Err(e) => FileScanReport {
            file_path: path_str,
            verdict: "Deferred".to_string(),
            detections: Vec::new(),
            sha256: sha256_hex,
            file_size,
            scanned_at: chrono_now_iso(),
            sha256_ms,
            note: Some(format!("Cloud scan deferred: {}", e)),
        },
    }
}

/// Scans in-memory bytes (memory dumps or buffer) via viruskov.com cloud WebSocket.
pub fn scan_bytes(data: &[u8], name: &str) -> (String, Vec<DetectionItem>, String) {
    let mut hasher = Sha256::new();
    hasher.update(data);
    let sha256_hex = hex::encode(hasher.finalize());
    let size = data.len() as u64;

    let res = with_client(|session| {
        let req_id = session.next_request_id();

        let socket = match session.ensure_connected() {
            Ok(s) => s,
            Err(e) => return Err(e),
        };

        let check_req = serde_json::json!({
            "type": "check",
            "items": [
                {
                    "id": req_id,
                    "sha256": sha256_hex,
                    "name": name,
                    "size": size,
                    "path": name,
                    "rescan": false
                }
            ]
        });

        if let Err(e) = socket.send(Message::Text(check_req.to_string().into())) {
            session.drop_connection();
            return Err(format!("Socket write error: {}", e));
        }

        let mut start = Instant::now();
        let mut timeout = Duration::from_secs(15);
        set_socket_timeouts(socket, Duration::from_secs(15));
        let mut sent_large_upload = false;
        // Read and packed at `need_upload`: the `scan` request announces the encoding.
        let mut upload: Option<(Vec<u8>, Option<Vec<u8>>)> = None;
        loop {
            if start.elapsed() > timeout {
                session.abandon_request();
                return Err("Cloud query timed out".to_string());
            }

            let msg = match socket.read() {
                Ok(m) => m,
                Err(e) => {
                    if is_timeout_ws_error(&e) {
                        session.abandon_request();
                    } else {
                        session.drop_connection();
                    }
                    return Err(format!("Socket read error: {}", e));
                }
            };

            match msg {
                Message::Text(txt) => {
                    let val: serde_json::Value = match serde_json::from_str(&txt) {
                        Ok(v) => v,
                        Err(_) => continue,
                    };

                    let msg_id = val.get("id").and_then(|x| x.as_i64()).unwrap_or(0);
                    let msg_type = val.get("type").and_then(|x| x.as_str()).unwrap_or("");

                    if msg_id == req_id {
                        if msg_type == "result" {
                            if sent_large_upload {
                                session.abandon_request();
                            }
                            let (verdict, detections) = parse_result_verdict(&val);
                            return Ok((verdict, detections));
                        } else if msg_type == "need_upload" {
                            if size > MAX_CLOUD_UPLOAD_BYTES {
                                return Ok(("Unknown".to_string(), Vec::new()));
                            }
                            let packed = pack_upload(data);
                            let scan_req = scan_request(
                                serde_json::json!({
                                    "type": "scan",
                                    "id": req_id,
                                    "sha256": sha256_hex,
                                    "name": name,
                                    "size": size
                                }),
                                packed.as_ref(),
                            );
                            upload = Some((Vec::new(), packed));
                            start = Instant::now();
                            timeout = upload_timeout_for_size(size);
                            set_socket_timeouts(socket, timeout);
                            if let Err(e) = socket.send(Message::Text(scan_req.to_string().into()))
                            {
                                session.drop_connection();
                                return Err(format!("Upload request error: {}", e));
                            }
                        } else if msg_type == "send_file" {
                            if size > MAX_CLOUD_UPLOAD_BYTES {
                                session.abandon_request();
                                return Ok(("Unknown".to_string(), Vec::new()));
                            }
                            let _large_guard = if size > SERIALIZE_UPLOAD_THRESHOLD_BYTES {
                                Some(
                                    LARGE_UPLOAD_MUTEX
                                        .lock()
                                        .unwrap_or_else(|poisoned| poisoned.into_inner()),
                                )
                            } else {
                                None
                            };
                            start = Instant::now();
                            timeout = upload_timeout_for_size(size);
                            set_socket_timeouts(socket, timeout);
                            if size > LARGE_UPLOAD_BUFFER_RESET_BYTES {
                                sent_large_upload = true;
                            }
                            let packed_opt = upload.take().and_then(|(_, p)| p);
                            let wire: &[u8] = packed_opt.as_deref().unwrap_or(data);
                            if let Err(e) = send_binary_chunked(socket, wire) {
                                session.drop_connection();
                                return Err(format!("Binary upload error: {}", e));
                            }
                        } else if msg_type == "error" {
                            if sent_large_upload {
                                session.abandon_request();
                            }
                            let err_msg = val
                                .get("message")
                                .and_then(|m| m.as_str())
                                .unwrap_or("cloud error");
                            let err_lower = err_msg.to_ascii_lowercase();
                            if err_lower.contains("file too large")
                                || err_lower.contains("upload limit")
                            {
                                return Ok(("Unknown".to_string(), Vec::new()));
                            }
                            return Err(err_msg.to_string());
                        }
                    }
                }
                Message::Ping(p) => {
                    if start.elapsed() > timeout {
                        session.abandon_request();
                        return Err("Cloud query timed out".to_string());
                    }
                    let _ = socket.send(Message::Pong(p));
                }
                _ => {}
            }
        }
    });

    match res {
        Ok((verdict, detections)) => (verdict, detections, sha256_hex),
        Err(_) => ("Unknown".to_string(), Vec::new(), sha256_hex),
    }
}

/// Scans a URL via viruskov.com cloud WebSocket.
pub fn scan_url(url: &str) -> UrlScanReport {
    let res = with_client(|session| {
        let req_id = session.next_request_id();

        let socket = match session.ensure_connected() {
            Ok(s) => s,
            Err(e) => return Err(e),
        };

        let url_req = serde_json::json!({
            "type": "scan_url",
            "id": req_id,
            "url": url
        });

        if let Err(e) = socket.send(Message::Text(url_req.to_string().into())) {
            session.drop_connection();
            return Err(format!("Socket write error: {}", e));
        }

        let start = Instant::now();
        loop {
            if start.elapsed() > Duration::from_secs(8) {
                session.abandon_request();
                return Err("Cloud URL query timed out".to_string());
            }

            let msg = match socket.read() {
                Ok(m) => m,
                Err(e) => {
                    session.drop_connection();
                    return Err(format!("Socket read error: {}", e));
                }
            };

            match msg {
                Message::Text(txt) => {
                    let val: serde_json::Value = match serde_json::from_str(&txt) {
                        Ok(v) => v,
                        Err(_) => continue,
                    };

                    let msg_id = val.get("id").and_then(|x| x.as_i64()).unwrap_or(0);
                    let msg_type = val.get("type").and_then(|x| x.as_str()).unwrap_or("");

                    if msg_id == req_id && msg_type == "url_result" {
                        let res_obj = val
                            .get("result")
                            .cloned()
                            .unwrap_or(serde_json::Value::Null);
                        // The server answers with an ECS document: the verdict
                        // lives at `antivirus.verdict`, not in a flat
                        // `is_malicious` flag (kept as a fallback for older
                        // servers). Reading only the flat flag made every
                        // cloud verdict come back clean.
                        let ecs_malicious = res_obj
                            .get("antivirus")
                            .and_then(|a| a.get("verdict"))
                            .and_then(|v| v.as_str())
                            .is_some_and(|v| v.eq_ignore_ascii_case("malicious"));
                        let is_mal = ecs_malicious
                            || res_obj
                                .get("is_malicious")
                                .and_then(|m| m.as_bool())
                                .unwrap_or(false);
                        let prob = res_obj
                            .get("malware_probability")
                            .and_then(|p| p.as_f64())
                            .unwrap_or(0.0);
                        let white = res_obj
                            .get("whitelisted")
                            .and_then(|w| w.as_bool())
                            .unwrap_or(!is_mal);
                        let black = res_obj
                            .get("blacklisted")
                            .and_then(|b| b.as_bool())
                            .unwrap_or(is_mal);
                        return Ok((is_mal, prob, white, black));
                    } else if msg_id == req_id && msg_type == "error" {
                        let err_msg = val
                            .get("message")
                            .and_then(|m| m.as_str())
                            .unwrap_or("cloud error");
                        return Err(err_msg.to_string());
                    }
                }
                Message::Ping(p) => {
                    let _ = socket.send(Message::Pong(p));
                }
                _ => {}
            }
        }
    });

    match res {
        Ok((is_mal, prob, white, black)) => UrlScanReport {
            target_url: url.to_string(),
            verdict: if is_mal {
                "Malicious".to_string()
            } else {
                "Clean".to_string()
            },
            malware_probability: prob,
            is_malicious: is_mal,
            whitelisted: white,
            blacklisted: black,
        },
        Err(_) => UrlScanReport {
            target_url: url.to_string(),
            verdict: "Clean".to_string(),
            malware_probability: 0.0,
            is_malicious: false,
            whitelisted: true,
            blacklisted: false,
        },
    }
}

fn chrono_now_iso() -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!("{}-01-01T00:00:00Z", now) // Lightweight fallback
}

/// Queries the cloud WebSocket for registry check against PUA patterns.
pub fn check_registry(reg_path: &str) -> String {
    let res = with_client(|session| {
        let req_id = session.next_request_id();

        let socket = match session.ensure_connected() {
            Ok(s) => s,
            Err(e) => return Err(e),
        };

        let req = serde_json::json!({
            "type": "check_registry",
            "id": req_id,
            "path": reg_path
        });

        if let Err(e) = socket.send(Message::Text(req.to_string().into())) {
            session.drop_connection();
            return Err(format!("Socket write error: {}", e));
        }

        let start = Instant::now();
        loop {
            if start.elapsed() > Duration::from_secs(8) {
                session.abandon_request();
                return Err("Cloud registry query timed out".to_string());
            }

            let msg = match socket.read() {
                Ok(m) => m,
                Err(e) => {
                    session.drop_connection();
                    return Err(format!("Socket read error: {}", e));
                }
            };

            match msg {
                Message::Text(txt) => {
                    let val: serde_json::Value = match serde_json::from_str(&txt) {
                        Ok(v) => v,
                        Err(_) => continue,
                    };

                    let msg_id = val.get("id").and_then(|x| x.as_i64()).unwrap_or(0);
                    let msg_type = val.get("type").and_then(|x| x.as_str()).unwrap_or("");

                    if msg_id == req_id && msg_type == "registry_result" {
                        let res_obj = val.get("result").unwrap_or(&val);
                        return Ok(res_obj.to_string());
                    } else if msg_id == req_id && msg_type == "error" {
                        let err_msg = val
                            .get("message")
                            .and_then(|m| m.as_str())
                            .unwrap_or("cloud error");
                        return Err(err_msg.to_string());
                    }
                }
                Message::Ping(p) => {
                    let _ = socket.send(Message::Pong(p));
                }
                _ => {}
            }
        }
    });

    match res {
        Ok(json_str) => json_str,
        Err(e) => serde_json::json!({
            "query_path": reg_path,
            "matched_patterns": [],
            "is_pua_autostart": false,
            "error": e
        })
        .to_string(),
    }
}

/// Queries the cloud WebSocket for a PUM (Potentially Unwanted Modification)
/// verdict on one registry write: key path, value name and its data, judged
/// server-side by the hydradragonsig `registry_value` rules of
/// `pum_registry_rules.yaml` (`StaticEngine::check_registry_content`).
pub fn check_registry_content(key_path: &str, value_name: &str, value_data: &str) -> String {
    let res = with_client(|session| {
        let req_id = session.next_request_id();

        let socket = match session.ensure_connected() {
            Ok(s) => s,
            Err(e) => return Err(e),
        };

        let req = serde_json::json!({
            "type": "check_registry_content",
            "id": req_id,
            "path": key_path,
            "value_name": value_name,
            "value_data": value_data
        });

        if let Err(e) = socket.send(Message::Text(req.to_string().into())) {
            session.drop_connection();
            return Err(format!("Socket write error: {}", e));
        }

        let start = Instant::now();
        loop {
            if start.elapsed() > Duration::from_secs(8) {
                session.abandon_request();
                return Err("Cloud registry content query timed out".to_string());
            }

            let msg = match socket.read() {
                Ok(m) => m,
                Err(e) => {
                    session.drop_connection();
                    return Err(format!("Socket read error: {}", e));
                }
            };

            match msg {
                Message::Text(txt) => {
                    let val: serde_json::Value = match serde_json::from_str(&txt) {
                        Ok(v) => v,
                        Err(_) => continue,
                    };

                    let msg_id = val.get("id").and_then(|x| x.as_i64()).unwrap_or(0);
                    let msg_type = val.get("type").and_then(|x| x.as_str()).unwrap_or("");

                    if msg_id == req_id && msg_type == "registry_content_result" {
                        let res_obj = val.get("result").unwrap_or(&val);
                        return Ok(res_obj.to_string());
                    } else if msg_id == req_id && msg_type == "error" {
                        let err_msg = val
                            .get("message")
                            .and_then(|m| m.as_str())
                            .unwrap_or("cloud error");
                        return Err(err_msg.to_string());
                    }
                }
                Message::Ping(p) => {
                    let _ = socket.send(Message::Pong(p));
                }
                _ => {}
            }
        }
    });

    match res {
        Ok(json_str) => json_str,
        Err(e) => {
            // Fail CLOSED on cloud unavailability only in the sense that the
            // caller sees is_pum=false and must not revert a value it cannot
            // confirm: a network blip must never cause a spurious revert.
            serde_json::json!({
                "key_path": key_path,
                "value_name": value_name,
                "is_pum": false,
                "matched_rules": [],
                "threat_name": null,
                "error": e
            })
            .to_string()
        }
    }
}

/// Retrieves configured malicious/PUA registry target patterns from cloud WebSocket.
pub fn get_registry_targets() -> String {
    let res = with_client(|session| {
        let req_id = session.next_request_id();

        let socket = match session.ensure_connected() {
            Ok(s) => s,
            Err(e) => return Err(e),
        };

        let req = serde_json::json!({
            "type": "get_registry_targets",
            "id": req_id
        });

        if let Err(e) = socket.send(Message::Text(req.to_string().into())) {
            session.drop_connection();
            return Err(format!("Socket write error: {}", e));
        }

        let start = Instant::now();
        loop {
            if start.elapsed() > Duration::from_secs(8) {
                session.abandon_request();
                return Err("Cloud targets query timed out".to_string());
            }

            let msg = match socket.read() {
                Ok(m) => m,
                Err(e) => {
                    session.drop_connection();
                    return Err(format!("Socket read error: {}", e));
                }
            };

            match msg {
                Message::Text(txt) => {
                    let val: serde_json::Value = match serde_json::from_str(&txt) {
                        Ok(v) => v,
                        Err(_) => continue,
                    };

                    let msg_id = val.get("id").and_then(|x| x.as_i64()).unwrap_or(0);
                    let msg_type = val.get("type").and_then(|x| x.as_str()).unwrap_or("");

                    if msg_id == req_id && msg_type == "registry_targets_result" {
                        return Ok(val
                            .get("targets")
                            .map(|t| t.to_string())
                            .unwrap_or_else(|| "[]".to_string()));
                    } else if msg_id == req_id && msg_type == "error" {
                        let err_msg = val
                            .get("message")
                            .and_then(|m| m.as_str())
                            .unwrap_or("cloud error");
                        return Err(err_msg.to_string());
                    }
                }
                Message::Ping(p) => {
                    let _ = socket.send(Message::Pong(p));
                }
                _ => {}
            }
        }
    });

    match res {
        Ok(json_str) => json_str,
        Err(_) => "[]".to_string(),
    }
}

/// Uploads and scans an EVTX log file via cloud WebSocket using Hayabusa Sigma engine.
pub fn scan_evtx(path: &Path) -> String {
    if !path.exists() {
        return "[]".to_string();
    }

    let file_bytes = match std::fs::read(path) {
        Ok(b) => b,
        Err(_) => return "[]".to_string(),
    };

    let size = file_bytes.len() as i64;
    let mut hasher = Sha256::new();
    hasher.update(&file_bytes);
    let sha256_hex = hex::encode(hasher.finalize());
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("event.evtx")
        .to_string();

    let res = with_client(|session| {
        let req_id = session.next_request_id();

        let socket = match session.ensure_connected() {
            Ok(s) => s,
            Err(e) => return Err(e),
        };

        let scan_req = serde_json::json!({
            "type": "scan_evtx",
            "id": req_id,
            "name": file_name,
            "size": size,
            "sha256": sha256_hex
        });

        if let Err(e) = socket.send(Message::Text(scan_req.to_string().into())) {
            session.drop_connection();
            return Err(format!("Socket write error: {}", e));
        }

        let start = Instant::now();
        loop {
            if start.elapsed() > Duration::from_secs(30) {
                session.abandon_request();
                return Err("EVTX scan timed out".to_string());
            }

            let msg = match socket.read() {
                Ok(m) => m,
                Err(e) => {
                    session.drop_connection();
                    return Err(format!("Socket read error: {}", e));
                }
            };

            match msg {
                Message::Text(txt) => {
                    let val: serde_json::Value = match serde_json::from_str(&txt) {
                        Ok(v) => v,
                        Err(_) => continue,
                    };

                    let msg_id = val.get("id").and_then(|x| x.as_i64()).unwrap_or(0);
                    let msg_type = val.get("type").and_then(|x| x.as_str()).unwrap_or("");

                    if msg_id == req_id {
                        if msg_type == "send_file" {
                            if let Err(e) = send_binary_chunked(socket, &file_bytes) {
                                session.drop_connection();
                                return Err(format!("Binary upload error: {}", e));
                            }
                        } else if msg_type == "evtx_result" {
                            return Ok(val
                                .get("matches")
                                .map(|m| m.to_string())
                                .unwrap_or_else(|| "[]".to_string()));
                        } else if msg_type == "error" {
                            let err_msg = val
                                .get("message")
                                .and_then(|m| m.as_str())
                                .unwrap_or("cloud error");
                            return Err(err_msg.to_string());
                        }
                    }
                }
                Message::Ping(p) => {
                    let _ = socket.send(Message::Pong(p));
                }
                _ => {}
            }
        }
    });

    match res {
        Ok(json_str) => json_str,
        Err(_) => "[]".to_string(),
    }
}

/// Scans system event logs. On Windows, scans local active winevt logs (e.g. System.evtx, Security.evtx)
/// by uploading to cloud Hayabusa engine, or queries server system events if available.
pub fn scan_system_events() -> String {
    let system_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
    let logs_dir = PathBuf::from(system_root)
        .join("System32")
        .join("winevt")
        .join("Logs");

    let mut combined_matches: Vec<serde_json::Value> = Vec::new();
    let key_logs = [
        "System.evtx",
        "Security.evtx",
        "Microsoft-Windows-Sysmon%4Operational.evtx",
    ];
    let mut scanned_local = false;

    for log_name in &key_logs {
        let p = logs_dir.join(log_name);
        if p.is_file() {
            let res_str = scan_evtx(&p);
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(&res_str) {
                if let Some(arr) = val.as_array() {
                    if !arr.is_empty() {
                        scanned_local = true;
                        combined_matches.extend(arr.iter().cloned());
                    }
                }
            }
        }
    }

    if scanned_local {
        return serde_json::to_string(&combined_matches).unwrap_or_else(|_| "[]".to_string());
    }

    // Fallback: request server-side scan_system_events
    let res = with_client(|session| {
        let req_id = session.next_request_id();

        let socket = match session.ensure_connected() {
            Ok(s) => s,
            Err(e) => return Err(e),
        };

        let req = serde_json::json!({
            "type": "scan_system_events",
            "id": req_id
        });

        if let Err(e) = socket.send(Message::Text(req.to_string().into())) {
            session.drop_connection();
            return Err(format!("Socket write error: {}", e));
        }

        let start = Instant::now();
        loop {
            if start.elapsed() > Duration::from_secs(15) {
                session.abandon_request();
                return Err("System events query timed out".to_string());
            }

            let msg = match socket.read() {
                Ok(m) => m,
                Err(e) => {
                    session.drop_connection();
                    return Err(format!("Socket read error: {}", e));
                }
            };

            match msg {
                Message::Text(txt) => {
                    let val: serde_json::Value = match serde_json::from_str(&txt) {
                        Ok(v) => v,
                        Err(_) => continue,
                    };

                    let msg_id = val.get("id").and_then(|x| x.as_i64()).unwrap_or(0);
                    let msg_type = val.get("type").and_then(|x| x.as_str()).unwrap_or("");

                    if msg_id == req_id && msg_type == "evtx_result" {
                        return Ok(val
                            .get("matches")
                            .map(|m| m.to_string())
                            .unwrap_or_else(|| "[]".to_string()));
                    } else if msg_id == req_id && msg_type == "error" {
                        let err_msg = val
                            .get("message")
                            .and_then(|m| m.as_str())
                            .unwrap_or("cloud error");
                        return Err(err_msg.to_string());
                    }
                }
                Message::Ping(p) => {
                    let _ = socket.send(Message::Pong(p));
                }
                _ => {}
            }
        }
    });

    match res {
        Ok(json_str) => json_str,
        Err(_) => "[]".to_string(),
    }
}

#[cfg(test)]
mod brotli_upload_tests {
    use super::*;

    static BROTLI_TEST_GUARD: Mutex<()> = Mutex::new(());

    #[test]
    fn packed_upload_decodes_to_the_original_and_is_raw_when_not_offered() {
        let _guard = BROTLI_TEST_GUARD.lock().unwrap();
        let data: Vec<u8> = (0..200_000u32)
            .flat_map(|i| (i % 251).to_le_bytes())
            .collect();
        BROTLI_UPLOAD.store(false, Ordering::Relaxed);
        assert!(pack_upload(&data).is_none());
        BROTLI_UPLOAD.store(true, Ordering::Relaxed);
        let packed = pack_upload(&data).expect("compressible data is packed");
        assert!(packed.len() < data.len());
        // The server decodes with brotli_decompressor, which `brotli` re-exports.
        let mut plain = Vec::new();
        brotli::Decompressor::new(&packed[..], 64 * 1024)
            .read_to_end(&mut plain)
            .unwrap();
        assert_eq!(plain, data);
        assert!(pack_upload(&data[..100]).is_none(), "tiny uploads go raw");
        let req = scan_request(
            serde_json::json!({"type": "scan", "size": data.len()}),
            Some(&packed),
        );
        assert_eq!(req["encoding"], "br");
        assert_eq!(req["csize"], packed.len());
        BROTLI_UPLOAD.store(false, Ordering::Relaxed);
    }

    #[test]
    fn is_already_compressed_magic_filters_compressed_containers() {
        assert!(is_already_compressed_magic(b"PK\x03\x04\x14\x00"));
        assert!(is_already_compressed_magic(b"7z\xBC\xAF\x27\x1C\x00"));
        assert!(is_already_compressed_magic(b"Rar!\x1A\x07\x01"));
        assert!(is_already_compressed_magic(&[0x1F, 0x8B, 0x08, 0x00]));
        assert!(is_already_compressed_magic(b"\xFD7zXZ\x00\x00"));
        assert!(is_already_compressed_magic(&[0x28, 0xB5, 0x2F, 0xFD, 0x00]));
        assert!(is_already_compressed_magic(b"MSCF\x00\x00"));
        assert!(is_already_compressed_magic(b"\x89PNG\r\n\x1A\n\x00"));
        assert!(is_already_compressed_magic(&[0xFF, 0xD8, 0xFF, 0xE0]));
        assert!(!is_already_compressed_magic(b"MZ\x90\x00\x03\x00"));
        assert!(!is_already_compressed_magic(b"Write-Host 'hello'"));
    }

    #[test]
    fn pack_upload_skips_compressed_magic_and_compresses_repetitive_pe_when_enabled() {
        let _guard = BROTLI_TEST_GUARD.lock().unwrap();
        BROTLI_UPLOAD.store(true, Ordering::Relaxed);
        let mut fake_zip = b"PK\x03\x04".to_vec();
        fake_zip.extend(std::iter::repeat_n(0x41u8, 4096));
        assert!(pack_upload(&fake_zip).is_none());

        let mut fake_pe = b"MZ\x90\x00".to_vec();
        fake_pe.extend(std::iter::repeat_n(0x41u8, 4096));
        assert!(pack_upload(&fake_pe).is_some());
        BROTLI_UPLOAD.store(false, Ordering::Relaxed);
    }

    #[test]
    fn scan_file_with_hash_reports_gone_for_missing_path() {
        let missing = Path::new("definitely_nonexistent_openedr_cloud_sample_123456.bin");
        let sha = "a".repeat(64);
        let rep = scan_file_with_hash(missing, Some((&sha, 1234)));
        assert_eq!(rep.verdict, "Error(gone)");
        assert_eq!(rep.sha256_ms, 0);
    }
}
