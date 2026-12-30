//! Zero-Trust Public-Key Pinned Remote Management Agent (`viruskov.com/console/`).
//!
//! Only the user's Public Key (`VKPUB-...`) is ever stored on the endpoint (under
//! `%ProgramData%\edrsvc\console_public_key.txt`). Every remote command pulled from the
//! server carries an ECDSA P-256 signature verified locally via Windows CNG (`bcrypt.dll`)
//! plus timestamp and nonce replay protection before execution.

use std::collections::{HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::logging::Logging;

const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(8);
const IDLE_POLL_INTERVAL: Duration = Duration::from_secs(3);
const MAX_CLOCK_SKEW_SECS: i64 = 600;
const REPLAY_CACHE_CAP: usize = 2048;

static STARTED: AtomicBool = AtomicBool::new(false);

#[derive(Debug, Clone, Serialize)]
struct QuarantineEntry {
    file_name: String,
    original_path: String,
    detection: String,
    sha256: String,
    timestamp: u64,
    original_size: usize,
}

#[derive(Debug, Deserialize)]
struct HeartbeatResponse {
    #[serde(default)]
    ok: bool,
    #[serde(default)]
    workspace_id: String,
    #[serde(default)]
    pending_commands: Vec<SignedRemoteCommand>,
}

#[derive(Debug, Deserialize)]
struct SignedRemoteCommand {
    command_id: String,
    action: String,
    params_json: String,
    issued_at: i64,
    nonce: String,
    signature: String,
}

#[derive(Default)]
struct ReplayGuard {
    set: HashSet<String>,
    order: VecDeque<String>,
}

fn replay_guard() -> &'static Mutex<ReplayGuard> {
    static GUARD: OnceLock<Mutex<ReplayGuard>> = OnceLock::new();
    GUARD.get_or_init(|| Mutex::new(ReplayGuard::default()))
}

fn claim_command_id(id: &str) -> bool {
    let key = id.trim();
    if key.is_empty() {
        return false;
    }
    let Ok(mut g) = replay_guard().lock() else {
        return false;
    };
    if g.set.contains(key) {
        return false;
    }
    if g.order.len() >= REPLAY_CACHE_CAP {
        if let Some(old) = g.order.pop_front() {
            g.set.remove(&old);
        }
    }
    g.set.insert(key.to_string());
    g.order.push_back(key.to_string());
    true
}

fn unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(target_os = "windows")]
fn generate_random_hex_32() -> String {
    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn SystemFunction036(buf: *mut u8, len: u32) -> u8;
    }
    let mut buf = [0u8; 32];
    let ok = unsafe { SystemFunction036(buf.as_mut_ptr(), buf.len() as u32) };
    if ok == 0 {
        let mut h = Sha256::new();
        h.update(unix_secs().to_le_bytes());
        h.update(std::process::id().to_le_bytes());
        let fallback: [u8; 32] = h.finalize().into();
        return hex::encode(fallback);
    }
    hex::encode(buf)
}

#[cfg(not(target_os = "windows"))]
fn generate_random_hex_32() -> String {
    let mut h = Sha256::new();
    h.update(unix_secs().to_le_bytes());
    h.update(std::process::id().to_le_bytes());
    hex::encode(h.finalize())
}

#[derive(Debug, Serialize, Deserialize)]
struct StoredAgentToken {
    public_key: String,
    agent_token: String,
}

fn console_data_dir() -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        std::env::var_os("ProgramData")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"))
            .join("edrsvc")
    }
    #[cfg(not(target_os = "windows"))]
    {
        std::env::temp_dir().join("edrsvc")
    }
}

fn pub_key_path_in(dir: &Path) -> PathBuf {
    dir.join("console_public_key.txt")
}

fn agent_token_path_in(dir: &Path) -> PathBuf {
    dir.join("console_agent_token.txt")
}

fn read_public_key_in(dir: &Path) -> Option<String> {
    let raw = std::fs::read_to_string(pub_key_path_in(dir)).ok()?;
    let trimmed = raw.trim().to_string();
    trimmed.starts_with("VKPUB-").then_some(trimmed)
}

fn read_configured_public_key() -> Option<String> {
    let env_k = std::env::var("VIRUSKOV_CONSOLE_PUBKEY")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| s.starts_with("VKPUB-"));
    env_k.or_else(|| read_public_key_in(&console_data_dir()))
}

fn ensure_agent_token_in(dir: &Path, pub_key: &str) -> String {
    let tok_path = agent_token_path_in(dir);
    if let Ok(raw) = std::fs::read_to_string(&tok_path) {
        if let Ok(state) = serde_json::from_str::<StoredAgentToken>(&raw) {
            if state.public_key == pub_key && state.agent_token.len() >= 32 {
                return state.agent_token;
            }
        }
    }
    let fresh = generate_random_hex_32();
    if std::fs::create_dir_all(dir).is_ok() {
        let state = StoredAgentToken {
            public_key: pub_key.to_string(),
            agent_token: fresh.clone(),
        };
        if let Ok(json) = serde_json::to_string(&state) {
            let _ = std::fs::write(&tok_path, json);
        }
    }
    fresh
}

fn ensure_agent_token(pub_key: &str) -> String {
    ensure_agent_token_in(&console_data_dir(), pub_key)
}

fn clear_agent_token_in(dir: &Path) {
    let _ = std::fs::remove_file(agent_token_path_in(dir));
}

fn clear_pairing_in(dir: &Path) {
    let _ = std::fs::remove_file(pub_key_path_in(dir));
    clear_agent_token_in(dir);
}

fn parse_vkpub(raw_key: &str) -> Result<[u8; 65], String> {
    let b64 = raw_key
        .trim()
        .strip_prefix("VKPUB-")
        .ok_or_else(|| "Public key must start with VKPUB-".to_string())?;
    let bytes = URL_SAFE_NO_PAD
        .decode(b64)
        .map_err(|_| "Invalid VKPUB- base64url".to_string())?;
    if bytes.len() != 65 || bytes[0] != 0x04 {
        return Err("Invalid uncompressed P-256 public key length".to_string());
    }
    let mut out = [0u8; 65];
    out.copy_from_slice(&bytes);
    Ok(out)
}

#[cfg(target_os = "windows")]
fn verify_ecdsa_p256(pub_key: &str, message: &[u8], sig_b64u: &str) -> Result<bool, String> {
    use std::ffi::c_void;

    #[link(name = "bcrypt")]
    unsafe extern "system" {
        fn BCryptOpenAlgorithmProvider(
            ph_algorithm: *mut *mut c_void,
            psz_alg_id: *const u16,
            psz_implementation: *const u16,
            dw_flags: u32,
        ) -> i32;
        fn BCryptCloseAlgorithmProvider(h_algorithm: *mut c_void, dw_flags: u32) -> i32;
        fn BCryptImportKeyPair(
            h_algorithm: *mut c_void,
            h_import_key: *mut c_void,
            psz_blob_type: *const u16,
            ph_key: *mut *mut c_void,
            pb_input: *mut u8,
            cb_input: u32,
            dw_flags: u32,
        ) -> i32;
        fn BCryptDestroyKey(h_key: *mut c_void) -> i32;
        fn BCryptVerifySignature(
            h_key: *mut c_void,
            p_padding_info: *const c_void,
            pb_hash: *mut u8,
            cb_hash: u32,
            pb_signature: *mut u8,
            cb_signature: u32,
            dw_flags: u32,
        ) -> i32;
    }

    let raw_pub = parse_vkpub(pub_key)?;
    let mut sig = URL_SAFE_NO_PAD
        .decode(sig_b64u.trim())
        .map_err(|_| "Invalid signature encoding".to_string())?;
    if sig.len() != 64 {
        return Err("Invalid ECDSA P-256 signature length".to_string());
    }

    let mut hasher = Sha256::new();
    hasher.update(message);
    let mut hash: [u8; 32] = hasher.finalize().into();

    let mut blob = [0u8; 72];
    blob[0..4].copy_from_slice(&0x3153_4345u32.to_le_bytes()); // BCRYPT_ECDSA_PUBLIC_P256_MAGIC ("ECS1")
    blob[4..8].copy_from_slice(&32u32.to_le_bytes());
    blob[8..72].copy_from_slice(&raw_pub[1..65]);

    const ALG_ECDSA_P256: &[u16] = &[
        b'E' as u16,
        b'C' as u16,
        b'D' as u16,
        b'S' as u16,
        b'A' as u16,
        b'_' as u16,
        b'P' as u16,
        b'2' as u16,
        b'5' as u16,
        b'6' as u16,
        0,
    ];
    const BLOB_ECCPUBLIC: &[u16] = &[
        b'E' as u16,
        b'C' as u16,
        b'C' as u16,
        b'P' as u16,
        b'U' as u16,
        b'B' as u16,
        b'L' as u16,
        b'I' as u16,
        b'C' as u16,
        b'B' as u16,
        b'L' as u16,
        b'O' as u16,
        b'B' as u16,
        0,
    ];

    unsafe {
        let mut alg: *mut c_void = std::ptr::null_mut();
        let st_alg =
            BCryptOpenAlgorithmProvider(&mut alg, ALG_ECDSA_P256.as_ptr(), std::ptr::null(), 0);
        if st_alg != 0 || alg.is_null() {
            return Err(format!(
                "BCryptOpenAlgorithmProvider failed: 0x{st_alg:08x}"
            ));
        }
        let mut key: *mut c_void = std::ptr::null_mut();
        let st_imp = BCryptImportKeyPair(
            alg,
            std::ptr::null_mut(),
            BLOB_ECCPUBLIC.as_ptr(),
            &mut key,
            blob.as_mut_ptr(),
            blob.len() as u32,
            0,
        );
        if st_imp != 0 || key.is_null() {
            BCryptCloseAlgorithmProvider(alg, 0);
            return Err(format!("BCryptImportKeyPair failed: 0x{st_imp:08x}"));
        }
        let st_ver = BCryptVerifySignature(
            key,
            std::ptr::null(),
            hash.as_mut_ptr(),
            hash.len() as u32,
            sig.as_mut_ptr(),
            sig.len() as u32,
            0,
        );
        BCryptDestroyKey(key);
        BCryptCloseAlgorithmProvider(alg, 0);
        Ok(st_ver == 0)
    }
}

#[cfg(not(target_os = "windows"))]
fn verify_ecdsa_p256(_pub_key: &str, _message: &[u8], _sig_b64u: &str) -> Result<bool, String> {
    Err("Windows CNG required".to_string())
}

fn canonical_command_message(
    command_id: &str,
    machine_id: &str,
    action: &str,
    params_json: &str,
    issued_at: i64,
    nonce: &str,
) -> String {
    format!(
        "VK-CMD-V1\n{}\n{}\n{}\n{}\n{}\n{}",
        command_id.trim(),
        machine_id.trim(),
        action.trim(),
        params_json,
        issued_at,
        nonce.trim()
    )
}

fn collect_quarantine_entries() -> Vec<QuarantineEntry> {
    let qdir = Path::new(crate::shared_def::QUARANTINE_PATH);
    let Ok(rd) = std::fs::read_dir(qdir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for ent in rd.flatten() {
        let p = ent.path();
        if p.extension().and_then(|e| e.to_str()) != Some("hqf") {
            continue;
        }
        let Some(fname) = p.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if let Ok(meta) = crate::windows::quarantine::read_meta(&p) {
            out.push(QuarantineEntry {
                file_name: fname.to_string(),
                original_path: meta.original_path,
                detection: meta.detection,
                sha256: meta.sha256,
                timestamp: meta.timestamp,
                original_size: meta.original_size,
            });
        }
        if out.len() >= 100 {
            break;
        }
    }
    out.sort_by(|a, b| b.timestamp.cmp(&a.timestamp));
    out
}

fn current_memory_mb() -> f64 {
    let mut sys = sysinfo::System::new();
    let pid = sysinfo::Pid::from_u32(std::process::id());
    sys.refresh_processes(sysinfo::ProcessesToUpdate::Some(&[pid]), true);
    sys.process(pid)
        .map(|p| p.memory() as f64 / (1024.0 * 1024.0))
        .unwrap_or(0.0)
}

fn safe_hqf_path(file_name: &str) -> Result<PathBuf, String> {
    let clean = file_name.trim();
    if clean.is_empty()
        || !clean.ends_with(".hqf")
        || clean.contains(['/', '\\'])
        || clean.contains("..")
    {
        return Err("Invalid quarantine .hqf filename".to_string());
    }
    Ok(Path::new(crate::shared_def::QUARANTINE_PATH).join(clean))
}

#[cfg(target_os = "windows")]
fn kill_pid_guarded(pid: u32) -> Result<String, String> {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Threading::{
        OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_TERMINATE,
        QueryFullProcessImageNameW, TerminateProcess,
    };

    if pid <= 4 || pid == std::process::id() {
        return Err(format!("Refusing to terminate protected/self PID {pid}"));
    }
    if let Some(reason) = crate::utils::protected_process_reason(pid, None) {
        return Err(format!("Protected process PID {pid}: {reason}"));
    }

    let mut image_path = String::new();
    unsafe {
        if let Ok(qh) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) {
            if !qh.is_invalid() {
                let mut buf = vec![0u16; 1024];
                let mut len = buf.len() as u32;
                if QueryFullProcessImageNameW(
                    qh,
                    PROCESS_NAME_WIN32,
                    windows::core::PWSTR(buf.as_mut_ptr()),
                    &mut len,
                )
                .as_bool()
                {
                    image_path = String::from_utf16_lossy(&buf[..len as usize]);
                }
                let _ = CloseHandle(qh);
            }
        }
    }
    if crate::edr_feedback::is_own_install_image(&image_path) {
        return Err(format!(
            "Refusing to terminate OpenEDR component PID {pid} ({image_path})"
        ));
    }

    unsafe {
        let handle = OpenProcess(PROCESS_TERMINATE, false, pid)
            .map_err(|e| format!("OpenProcess(PID {pid}) failed: {e}"))?;
        let res = TerminateProcess(handle, 1);
        let _ = CloseHandle(handle);
        if !res.as_bool() {
            return Err(format!("TerminateProcess(PID {pid}) failed"));
        }
    }
    Ok(format!("Terminated PID {pid} ({image_path})"))
}

#[cfg(not(target_os = "windows"))]
fn kill_pid_guarded(_pid: u32) -> Result<String, String> {
    Err("Process termination only supported on Windows".to_string())
}

fn scan_path_command(raw_path: &str) -> Result<String, String> {
    let target = Path::new(raw_path.trim());
    if !target.exists() {
        return Err(format!("Path does not exist: {}", target.display()));
    }
    let mut files = Vec::new();
    if target.is_file() {
        files.push(target.to_path_buf());
    } else if target.is_dir() {
        if let Ok(rd) = std::fs::read_dir(target) {
            for ent in rd.flatten() {
                let p = ent.path();
                if p.is_file() {
                    files.push(p);
                    if files.len() >= 50 {
                        break;
                    }
                }
            }
        }
    }
    let mut scanned = 0usize;
    let mut hits = Vec::new();
    for f in files {
        let Ok(meta) = std::fs::metadata(&f) else {
            continue;
        };
        if meta.len() == 0 || meta.len() > 32 * 1024 * 1024 {
            continue;
        }
        let Ok(bytes) = std::fs::read(&f) else {
            continue;
        };
        let fname = f
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("sample.bin");
        scanned += 1;
        if let Some(m) = crate::firewall::web_filter::scan_bytes_with_cloud(&bytes, fname) {
            hits.push(format!(
                "{} => {} ({})",
                f.display(),
                m.verdict,
                m.threat_name
            ));
        }
    }
    if hits.is_empty() {
        Ok(format!(
            "Scanned {scanned} file(s) at {}: 0 detections",
            target.display()
        ))
    } else {
        Ok(format!(
            "Scanned {scanned} file(s), {} detection(s): {}",
            hits.len(),
            hits.join("; ")
        ))
    }
}

fn execute_verified_command(
    pub_key: &str,
    machine_id: &str,
    cmd: &SignedRemoteCommand,
) -> Result<String, String> {
    let now = unix_secs();
    if (now - cmd.issued_at).abs() > MAX_CLOCK_SKEW_SECS {
        return Err("Signed command expired (timestamp outside window)".to_string());
    }
    let msg = canonical_command_message(
        &cmd.command_id,
        machine_id,
        &cmd.action,
        &cmd.params_json,
        cmd.issued_at,
        &cmd.nonce,
    );
    if !verify_ecdsa_p256(pub_key, msg.as_bytes(), &cmd.signature)? {
        return Err("Cryptographic signature verification failed".to_string());
    }
    let replay_key = format!("{}:{}", cmd.command_id, cmd.nonce);
    if !claim_command_id(&replay_key) {
        return Err("Duplicate/replayed command rejected".to_string());
    }

    let params: serde_json::Value =
        serde_json::from_str(&cmd.params_json).map_err(|e| format!("Invalid params_json: {e}"))?;

    match cmd.action.as_str() {
        "pause_protection" => {
            crate::ffi::owlyshield_dll_stop_protection();
            crate::globals::PROTECTION_PAUSED.store(true, Ordering::SeqCst);
            Ok("Protection paused on endpoint".to_string())
        }
        "resume_protection" => {
            crate::ffi::owlyshield_dll_start_protection();
            crate::globals::PROTECTION_PAUSED.store(false, Ordering::SeqCst);
            Ok("Protection resumed on endpoint".to_string())
        }
        "kill_process" => {
            let pid = params
                .get("pid")
                .and_then(|v| v.as_u64())
                .and_then(|v| u32::try_from(v).ok())
                .ok_or_else(|| "Missing valid pid".to_string())?;
            kill_pid_guarded(pid)
        }
        "quarantine_restore" => {
            let fname = params
                .get("file_name")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "Missing file_name".to_string())?;
            let qpath = safe_hqf_path(fname)?;
            let meta = crate::windows::quarantine::read_meta(&qpath)
                .map_err(|e| format!("Read quarantine meta failed: {e}"))?;
            let dst = PathBuf::from(&meta.original_path);
            if let Some(parent) = dst.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            crate::windows::quarantine::restore_file(&qpath, &dst)
                .map_err(|e| format!("Restore failed: {e}"))?;
            let _ = std::fs::remove_file(&qpath);
            Ok(format!("Restored {} -> {}", fname, meta.original_path))
        }
        "quarantine_delete" => {
            let fname = params
                .get("file_name")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "Missing file_name".to_string())?;
            let qpath = safe_hqf_path(fname)?;
            std::fs::remove_file(&qpath).map_err(|e| format!("Delete failed: {e}"))?;
            Ok(format!("Deleted quarantine container {fname}"))
        }
        "scan_path" => {
            let path = params
                .get("path")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "Missing path".to_string())?;
            scan_path_command(path)
        }
        other => Err(format!("Unsupported command action: {other}")),
    }
}

fn post_command_result(
    pub_key: &str,
    machine_id: &str,
    agent_token: &str,
    command_id: &str,
    ok: bool,
    output: &str,
) {
    let payload = serde_json::json!({
        "public_key": pub_key,
        "machine_id": machine_id,
        "agent_token": agent_token,
        "command_id": command_id,
        "ok": ok,
        "output": output,
    });
    if let Ok(body) = serde_json::to_vec(&payload) {
        let _ = crate::edr_feedback::post_to_server_timeout(
            "/api/v1/edr/console/agent/command-result",
            "application/json",
            None,
            &body,
            8000,
        );
    }
}

fn run_console_loop() {
    let machine_id = crate::edr_feedback::get_machine_guid();
    let hostname = hostname::get()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|_| "Windows-Endpoint".to_string());
    let os_version = sysinfo::System::long_os_version().unwrap_or_else(|| "Windows".to_string());
    let agent_version = crate::edr_version::EDR_VERSION.to_string();

    let mut notified_pub = String::new();

    loop {
        let Some(pub_key) = read_configured_public_key() else {
            clear_agent_token_in(&console_data_dir());
            notified_pub.clear();
            std::thread::sleep(IDLE_POLL_INTERVAL);
            continue;
        };

        let agent_token = ensure_agent_token(&pub_key);
        let quarantine_items = collect_quarantine_entries();
        let hb = serde_json::json!({
            "public_key": &pub_key,
            "machine_id": &machine_id,
            "agent_token": &agent_token,
            "hostname": &hostname,
            "os_version": &os_version,
            "agent_version": &agent_version,
            "protection_paused": crate::ffi::is_protection_stopped(),
            "memory_mb": current_memory_mb(),
            "quarantine_items": quarantine_items,
        });

        if let Ok(body) = serde_json::to_vec(&hb) {
            match crate::edr_feedback::post_to_server_timeout(
                "/api/v1/edr/console/agent/heartbeat",
                "application/json",
                None,
                &body,
                8000,
            ) {
                Ok((st, resp_bytes)) if (200..300).contains(&st) => {
                    if let Ok(parsed) = serde_json::from_slice::<HeartbeatResponse>(&resp_bytes) {
                        if parsed.ok && notified_pub != pub_key {
                            notified_pub = pub_key.clone();
                            let msg = format!("CONSOLE_ENROLLED:{}\n", parsed.workspace_id);
                            let _ = crate::edr_feedback::send_hips_pipe_raw(&msg);
                            Logging::info(&format!(
                                "[Remote Console] Endpoint paired to workspace {}",
                                parsed.workspace_id
                            ));
                        }
                        for cmd in parsed.pending_commands {
                            let res = execute_verified_command(&pub_key, &machine_id, &cmd);
                            let (ok, output) = match res {
                                Ok(msg) => (true, msg),
                                Err(err) => {
                                    Logging::warning(&format!(
                                        "[Remote Console] Rejected command {} ({}): {}",
                                        cmd.command_id, cmd.action, err
                                    ));
                                    (false, err)
                                }
                            };
                            post_command_result(
                                &pub_key,
                                &machine_id,
                                &agent_token,
                                &cmd.command_id,
                                ok,
                                &output,
                            );
                        }
                    }
                }
                Ok((401, _)) => {
                    // Server revoked or mismatch on old token: clear paired token & pubkey.
                    Logging::warning(
                        "[Remote Console] Server rejected pairing (HTTP 401); clearing console_public_key.txt",
                    );
                    clear_pairing_in(&console_data_dir());
                    notified_pub.clear();
                }
                _ => {}
            }
        }

        std::thread::sleep(HEARTBEAT_INTERVAL);
    }
}

/// Starts the zero-trust Web Management Console agent loop (once).
pub fn start() {
    if STARTED.swap(true, Ordering::SeqCst) {
        return;
    }
    let _ = std::thread::Builder::new()
        .name("edr-remote-console".into())
        .spawn(run_console_loop);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_test_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "edr_remote_console_test_{}_{}",
            name,
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn public_key_file_read_validates_prefix_and_trims() {
        let dir = temp_test_dir("pubkey");
        assert!(read_public_key_in(&dir).is_none());

        std::fs::write(pub_key_path_in(&dir), "   \r\n").unwrap();
        assert!(read_public_key_in(&dir).is_none());

        std::fs::write(pub_key_path_in(&dir), "VKPRIV-not-a-pubkey\n").unwrap();
        assert!(read_public_key_in(&dir).is_none());

        let sample = format!("VKPUB-{}", "A".repeat(88));
        std::fs::write(pub_key_path_in(&dir), format!("  {sample}\r\n")).unwrap();
        assert_eq!(read_public_key_in(&dir).as_deref(), Some(sample.as_str()));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn agent_token_persists_per_key_and_rotates_on_key_change() {
        let dir = temp_test_dir("token");
        let k1 = format!("VKPUB-{}", "A".repeat(88));
        let k2 = format!("VKPUB-{}", "B".repeat(88));

        let t1 = ensure_agent_token_in(&dir, &k1);
        assert!(t1.len() >= 32);
        assert_eq!(ensure_agent_token_in(&dir, &k1), t1);

        let t2 = ensure_agent_token_in(&dir, &k2);
        assert!(t2.len() >= 32);
        assert_ne!(t1, t2);
        assert_eq!(ensure_agent_token_in(&dir, &k2), t2);

        std::fs::write(pub_key_path_in(&dir), &k2).unwrap();
        clear_pairing_in(&dir);
        assert!(!pub_key_path_in(&dir).exists());
        assert!(!agent_token_path_in(&dir).exists());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
