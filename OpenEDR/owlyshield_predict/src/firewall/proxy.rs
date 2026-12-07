use bytes::Bytes;
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full};
use http_mitm_proxy::hyper::body::{Body as HttpBody, Frame, SizeHint};
use http_mitm_proxy::hyper::header::{HeaderMap, HeaderValue};
use http_mitm_proxy::{
    DefaultClient, MitmProxy,
    hyper::{
        StatusCode,
        http::{request::Parts as HttpRequestParts, response::Parts as HttpResponseParts},
        service::service_fn,
    },
    moka::sync::Cache,
};
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DnType, DnValue, IsCa, KeyPair,
    KeyUsagePurpose,
};
use std::collections::HashMap;
use std::io::Read;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{
    Arc, OnceLock, RwLock,
    atomic::{AtomicBool, AtomicU64, Ordering},
};
use std::task::Poll;
use tokio::sync::oneshot;

use super::engine::{FirewallSettings, LogEntry, LogLevel, emit_log_event};
use super::sdk::SdkRegistry;

/// Steer/accept counters: steer increments in engine.rs, accept increments at
/// the doorbell below (post-TLS-HTTP-parse). No per-event logging (flood).
pub(crate) static STEER_COUNT: AtomicU64 = AtomicU64::new(0);
pub(crate) static ACCEPT_COUNT: AtomicU64 = AtomicU64::new(0);

// ── CA persistence paths ───────────────────────────────────────────────────────

/// Directory-relative filenames used to persist the CA across restarts.
const CA_KEY_FILE: &str = "hydradragon_ca.key.der";
const CA_CERT_FILE: &str = "hydradragon_ca.der";

fn ca_dir() -> PathBuf {
    // Store under ProgramData so the CA persists across reinstalls/upgrades and
    // is not tied to the (read-mostly, self-protected) Program Files install dir.
    let dir = PathBuf::from(r"C:\ProgramData\edrsvc\ca");
    let _ = std::fs::create_dir_all(&dir);
    dir
}

lazy_static::lazy_static! {
    /// Thread-safe dynamic cache for hosts that use Certificate Pinning or custom CA validation.
    /// When a host fails TLS handshake or MITM interception, it is cached here so subsequent traffic
    /// automatically falls back to WFP Method A (kernel-level passive SNI/IP monitoring in Late Blocking Mode).
    pub static ref PINNING_FALLBACK_CACHE: Cache<String, bool> = Cache::builder()
        .max_capacity(4096)
        .time_to_live(std::time::Duration::from_secs(3600))
        .build();
}

/// Mark a host or domain for automatic WFP Method A fallback.
pub fn mark_host_as_pinning_fallback(host_or_ip: &str) {
    let clean = host_or_ip
        .trim()
        .trim_start_matches('.')
        .to_ascii_lowercase();
    if !clean.is_empty() {
        PINNING_FALLBACK_CACHE.insert(clean, true);
    }
}

/// Check if a host is in the dynamic WFP Method A fallback cache.
pub fn is_host_in_pinning_fallback(host_or_ip: &str) -> bool {
    let clean = host_or_ip
        .trim()
        .trim_start_matches('.')
        .to_ascii_lowercase();
    if clean.is_empty() {
        return false;
    }
    if PINNING_FALLBACK_CACHE.contains_key(&clean) {
        return true;
    }
    // Suffix match for subdomains
    PINNING_FALLBACK_CACHE.iter().any(|(cached_host, _)| {
        clean == *cached_host || clean.ends_with(&format!(".{}", cached_host))
    })
}

// ── CA generation ──────────────────────────────────────────────────────────────

/// A self-signed root CA bundle: the `Issuer` for signing child certs, plus the
/// DER-encoded certificate to install into trust stores.
pub struct CaBundle {
    pub issuer: rcgen::Issuer<'static, KeyPair>,
    pub cert_der: Vec<u8>,
}

// ── Generic header rewriting helpers ───────────────────────────────────────────

/// Rewrite any response/request body: **always update Content-Length, clear Transfer-Encoding**.
/// This is the generic fix: all body rewrites go through here.
fn safe_rewrite_headers(headers: &mut HeaderMap, new_body_len: usize) {
    headers.remove(http_mitm_proxy::hyper::header::TRANSFER_ENCODING);
    let content_len = new_body_len.to_string();
    if let Ok(hval) = HeaderValue::from_str(&content_len) {
        headers.insert(http_mitm_proxy::hyper::header::CONTENT_LENGTH, hval);
    }
}

/// Updates the Content-Length header in response parts when body size changes.
fn update_content_length_header(parts: &mut HttpResponseParts, new_body_len: usize) {
    safe_rewrite_headers(&mut parts.headers, new_body_len);
}

/// Updates the Content-Length header in request parts when body size changes.
fn update_request_content_length_header(parts: &mut HttpRequestParts, new_body_len: usize) {
    safe_rewrite_headers(&mut parts.headers, new_body_len);
}

/// Check if a HTTP status code should NOT have a body (1xx, 204, 304)
fn is_bodiless_status(status: u16) -> bool {
    (status >= 100 && status < 200) || status == 204 || status == 304
}

/// Computes a body-collection timeout that scales with the declared Content-Length.
/// Fixed 30s caps fail large downloads (>64 KB) on slower links, so larger bodies
/// are given proportionally more time while still bounding runaway transfers.
fn adaptive_body_timeout(
    base_secs: u64,
    content_length_header: Option<&str>,
) -> std::time::Duration {
    let base = std::time::Duration::from_secs(base_secs.max(1));
    let Some(len) = content_length_header.and_then(|v| v.trim().parse::<u64>().ok()) else {
        return base;
    };
    // Allow roughly 1 second of extra time per 64 KB of declared payload.
    let extra_secs = len.saturating_div(64 * 1024);
    // Bound the extra time so a bogus/huge Content-Length cannot hang forever.
    let bounded = std::time::Duration::from_secs(extra_secs.min(300));
    base + bounded
}

/// Boxed body error used by the proxy response stream.
type DynErr = Box<dyn std::error::Error + Send + Sync>;

/// Boxes a fully-buffered body into the proxy's response body type.
fn boxed_full(body: Bytes) -> BoxBody<Bytes, DynErr> {
    Full::new(body)
        .map_err(|never| -> DynErr { match never {} })
        .boxed()
}

/// Streams a response body: yields the already-buffered head bytes first,
/// then polls the remaining upstream `Incoming` body. This lets large bodies
/// (> `max_body`) pass through without ever being fully buffered in memory.
struct HeadThenStream {
    head: Bytes,
    head_pos: usize,
    rest: Option<http_mitm_proxy::hyper::body::Incoming>,
}

impl HttpBody for HeadThenStream {
    type Data = Bytes;
    type Error = DynErr;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        if self.head_pos < self.head.len() {
            let end = (self.head_pos + 8192).min(self.head.len());
            let chunk = self.head.slice(self.head_pos..end);
            self.head_pos = end;
            return Poll::Ready(Some(Ok(Frame::data(chunk))));
        }
        if let Some(rest) = self.rest.as_mut() {
            match Pin::new(rest).poll_frame(cx) {
                Poll::Ready(Some(Ok(frame))) => Poll::Ready(Some(Ok(frame))),
                Poll::Ready(Some(Err(e))) => Poll::Ready(Some(Err(Box::new(e)))),
                Poll::Ready(None) => {
                    self.rest = None;
                    Poll::Ready(None)
                }
                Poll::Pending => Poll::Pending,
            }
        } else {
            Poll::Ready(None)
        }
    }

    fn is_end_stream(&self) -> bool {
        self.head_pos >= self.head.len() && self.rest.is_none()
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::default()
    }
}

// ── Generic error response builders ────────────────────────────────────────────

/// Burp-style landing page served when the proxy address itself is visited
/// in a browser (e.g. http://127.0.0.1:8877/). Always English. Served
/// locally — never forwarded upstream (forwarding to self would loop the
/// proxy back into its own listener).
fn proxy_status_page(
    listen_addr: &str,
) -> http_mitm_proxy::hyper::Response<BoxBody<Bytes, DynErr>> {
    let html = format!(
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">\
         <title>HydraDragon Transparent TLS Proxy</title></head><body>\
         <h1>HydraDragon Transparent TLS Proxy is active and running.</h1>\
         <p>Listener: {}</p>\
         <p>This port intercepts outbound TLS for inspection. \
         Configure your targets via monitored hosts; all other traffic passes through untouched.</p>\
         </body></html>",
        listen_addr
    );
    let body = boxed_full(Bytes::from(html.into_bytes()));
    http_mitm_proxy::hyper::Response::builder()
        .status(StatusCode::OK)
        .header(
            http_mitm_proxy::hyper::header::CONTENT_TYPE,
            "text/html; charset=utf-8",
        )
        .body(body)
        .unwrap_or_else(|_| {
            http_mitm_proxy::hyper::Response::builder()
                .status(StatusCode::OK)
                .body(boxed_full(Bytes::new()))
                .unwrap()
        })
}

static CA_CRL_DER: OnceLock<Vec<u8>> = OnceLock::new();

pub fn set_ca_crl(crl_bytes: Vec<u8>) {
    let _ = CA_CRL_DER.set(crl_bytes);
}

pub fn get_ca_crl() -> Option<&'static [u8]> {
    CA_CRL_DER.get().map(|v| v.as_slice())
}

/// Serve the signed CRL so Windows CryptoAPI/Schannel revocation check succeeds.
fn proxy_crl_response(
    crl_bytes: &[u8],
) -> http_mitm_proxy::hyper::Response<BoxBody<Bytes, DynErr>> {
    let body = boxed_full(Bytes::copy_from_slice(crl_bytes));
    http_mitm_proxy::hyper::Response::builder()
        .status(StatusCode::OK)
        .header(
            http_mitm_proxy::hyper::header::CONTENT_TYPE,
            "application/pkix-crl",
        )
        .header(
            http_mitm_proxy::hyper::header::CACHE_CONTROL,
            "max-age=604800",
        )
        .body(body)
        .unwrap_or_else(|_| {
            http_mitm_proxy::hyper::Response::builder()
                .status(StatusCode::OK)
                .body(boxed_full(Bytes::new()))
                .unwrap()
        })
}

/// The upstream request failed on the connection itself, the way it does when a
/// pooled connection was already closed by the server: an HTTP/2 connection or
/// stream error, a closed connection or a request dropped before it was sent.
/// TLS, DNS and connect failures are not that: they would fail again.
fn is_stale_upstream_connection_error(err: &http_mitm_proxy::default_client::Error) -> bool {
    match err {
        http_mitm_proxy::default_client::Error::HyperError(e) => {
            e.is_canceled() || e.is_closed() || e.to_string().contains("http2 error")
        }
        _ => false,
    }
}

/// Build a 502 Bad Gateway response when upstream fails.
fn error_response_502() -> http_mitm_proxy::hyper::Response<BoxBody<Bytes, DynErr>> {
    let body = boxed_full(Bytes::from_static(b"Bad Gateway"));
    http_mitm_proxy::hyper::Response::builder()
        .status(StatusCode::BAD_GATEWAY)
        .body(body)
        .unwrap_or_else(|_| {
            http_mitm_proxy::hyper::Response::builder()
                .status(StatusCode::BAD_GATEWAY)
                .body(boxed_full(Bytes::new()))
                .unwrap()
        })
}

/// Validates that the request has a valid URI and method before forwarding.
fn validate_request(
    req: &http_mitm_proxy::hyper::Request<http_mitm_proxy::hyper::body::Incoming>,
) -> Result<(), String> {
    let uri = req.uri();

    // Check that URI has a host, or the request has a Host header
    if uri.host().is_none()
        && !req
            .headers()
            .contains_key(http_mitm_proxy::hyper::header::HOST)
    {
        return Err("Request missing host in URI and missing Host header".to_string());
    }

    // Check that method is valid
    let method = req.method().as_str();
    if method.is_empty() {
        return Err("Request has empty method".to_string());
    }

    Ok(())
}

/// Safely decompress gzip, brotli, or deflate payload for inspection in RAM.
/// Caps the maximum decompressed size to prevent decompression zip-bombs.
fn decompress_payload(
    data: &[u8],
    encoding: Option<&str>,
    max_decompressed_bytes: usize,
) -> Option<Vec<u8>> {
    let enc = encoding?.to_ascii_lowercase();
    let enc = enc.trim();

    if enc == "gzip" || enc == "x-gzip" {
        let mut decoder = flate2::read::GzDecoder::new(data);
        let mut buffer = Vec::new();
        let mut take = (&mut decoder).take(max_decompressed_bytes as u64);
        if take.read_to_end(&mut buffer).is_ok() && !buffer.is_empty() {
            return Some(buffer);
        }
    } else if enc == "deflate" {
        let mut decoder = flate2::read::ZlibDecoder::new(data);
        let mut buffer = Vec::new();
        let mut take = (&mut decoder).take(max_decompressed_bytes as u64);
        if take.read_to_end(&mut buffer).is_ok() && !buffer.is_empty() {
            return Some(buffer);
        }
    } else if enc == "br" {
        let mut decoder = brotli::Decompressor::new(data, 4096);
        let mut buffer = Vec::new();
        let mut take = (&mut decoder).take(max_decompressed_bytes as u64);
        if take.read_to_end(&mut buffer).is_ok() && !buffer.is_empty() {
            return Some(buffer);
        }
    }

    None
}

// ── Helper: build the CA `CertificateParams` with a fixed DN.
fn ca_params() -> CertificateParams {
    let mut params = CertificateParams::default();
    params.distinguished_name = rcgen::DistinguishedName::new();
    params.distinguished_name.push(
        DnType::CommonName,
        DnValue::Utf8String("HydraDragon Firewall CA".to_string()),
    );
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params
}

/// Load a previously persisted CA from disk, or generate a new one and save it.
///
/// By reusing the same CA across restarts the user only needs to install the
/// certificate into the trust store **once**.
///
/// Returns an error (rather than panicking) if the persisted CA is unusable and
/// a fresh key/certificate cannot be produced, so callers such as the installer
/// can abort setup instead of crashing across the FFI boundary.
pub fn generate_ca() -> Result<CaBundle, String> {
    let dir = ca_dir();
    let key_path = dir.join(CA_KEY_FILE);
    let cert_path = dir.join(CA_CERT_FILE);

    // ── Try to load an existing CA ─────────────────────────────────────────
    if key_path.exists() && cert_path.exists() {
        let key_bytes = std::fs::read(&key_path).map_err(|e| {
            format!(
                "Failed to read existing CA key from {}: {}",
                key_path.display(),
                e
            )
        })?;
        let cert_der = std::fs::read(&cert_path).map_err(|e| {
            format!(
                "Failed to read existing CA cert from {}: {}",
                cert_path.display(),
                e
            )
        })?;

        // Attempt TryFrom (DER PKCS#8), then PEM parsing
        let key: Result<KeyPair, String> = KeyPair::try_from(key_bytes.as_slice())
            .map_err(|e| e.to_string())
            .or_else(|_der_err| {
                if let Ok(s) = std::str::from_utf8(&key_bytes) {
                    if let Ok(k) = KeyPair::from_pem(s) {
                        return Ok(k);
                    }
                }
                Err(format!(
                    "KeyPair::try_from(DER) failed ({}), and PEM parse failed",
                    _der_err
                ))
            });

        match key {
            Ok(key) => {
                let params = ca_params();
                let issuer = rcgen::Issuer::new(params, key);
                let now = now_ts();
                emit_log_event(LogEntry {
                    id: format!("{}-ca-loaded-existing", now),
                    timestamp: now,
                    level: LogLevel::Info,
                    message: format!(
                        "Loaded existing HydraDragon CA from {} (DER size: {} bytes). No new CA generated.",
                        dir.display(),
                        cert_der.len()
                    ),
                });
                ensure_ca_crl(&issuer, &dir);
                return Ok(CaBundle { issuer, cert_der });
            }
            Err(e) => {
                // Working-internet fix (matches hydradragonfirewall-gui/src/proxy.rs):
                // Old working proxy regenerates on corrupt key instead of aborting.
                // Aborting here kills proxy start in engine.rs and blackholes
                // redirected traffic. Fall through to fresh generation.
                let now = now_ts();
                emit_log_event(LogEntry {
                    id: format!("{}-ca-corrupt-regen", now),
                    timestamp: now,
                    level: LogLevel::Warning,
                    message: format!(
                        "Existing CA key at {} unparsable ({}). Regenerating fresh CA like GUI version.",
                        key_path.display(),
                        e
                    ),
                });
            }
        }
    }

    // ── Generate a fresh CA ONLY when no existing CA files exist ───────────
    let params = ca_params();
    let key = KeyPair::generate().map_err(|e| format!("failed to generate CA key: {e}"))?;
    let cert: Certificate = params
        .self_signed(&key)
        .map_err(|e| format!("failed to self-sign CA certificate: {e}"))?;
    let cert_der = cert.der().to_vec();

    // Serialize the private key to PKCS#8 DER bytes for persistence.
    let key_der_bytes = key.serialize_der();
    let _ = std::fs::write(&key_path, &key_der_bytes);
    let _ = std::fs::write(&cert_path, &cert_der);

    let now = now_ts();
    emit_log_event(LogEntry {
        id: format!("{}-ca-created-new", now),
        timestamp: now,
        level: LogLevel::Info,
        message: format!(
            "First-time setup: Created new HydraDragon CA and saved to {}.",
            dir.display()
        ),
    });

    let params = ca_params();
    let issuer = rcgen::Issuer::new(params, key);

    ensure_ca_crl(&issuer, &dir);
    Ok(CaBundle { issuer, cert_der })
}

fn ensure_ca_crl(issuer: &rcgen::Issuer<'static, KeyPair>, dir: &std::path::Path) {
    let crl_path = dir.join("ca.crl");
    if let Ok(crl_bytes) = std::fs::read(&crl_path) {
        set_ca_crl(crl_bytes);
    } else if let Ok(crl) = http_mitm_proxy::generate_crl(issuer) {
        let _ = std::fs::write(&crl_path, &crl);
        set_ca_crl(crl);
    }
}

// ── Proxy runner ───────────────────────────────────────────────────────────────

fn now_ts() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

/// Start the Transparent TLS Proxy on `addr`, drive it until `stop_rx` fires.
pub async fn run_proxy(
    addr: SocketAddr,
    ca: rcgen::Issuer<'static, KeyPair>,
    sdk: Arc<RwLock<SdkRegistry>>,
    settings: Arc<RwLock<FirewallSettings>>,
    web_filter: Arc<super::web_filter::WebFilter>,
    proxy_alive: Arc<AtomicBool>,
    mut stop_rx: oneshot::Receiver<()>,
) {
    let handshake_timeout = {
        let s = settings.read().unwrap();
        std::time::Duration::from_millis(s.tls_proxy.handshake_timeout_ms)
    };
    http_mitm_proxy::set_crl_distribution_point(format!("http://{}/ca.crl", addr));
    let proxy =
        MitmProxy::new(Some(ca), Some(Cache::new(512))).with_handshake_timeout(handshake_timeout);

    let client = DefaultClient::new();

    let bind_result =
        proxy
            .bind_transparent_or_proxy(
                addr,
                service_fn(
                    move |req: http_mitm_proxy::hyper::Request<
                        http_mitm_proxy::hyper::body::Incoming,
                    >| {
                        let client = client.clone();
                        let sdk = sdk.clone();
                        let settings = settings.clone();
                        let web_filter = web_filter.clone();

                        // Doorbell: fires once TCP+TLS accept and HTTP parse
                        // succeed, BEFORE any upstream work. If steer lines
                        // exist but accept lines never do, steered packets
                        // never reach this socket (delivery path). If accept
                        // lines exist but no Proxy:/proxy-err follows, the
                        // handler hangs downstream (now bounded by the
                        // upstream timeout below).
                        let peer = req
                            .extensions()
                            .get::<http_mitm_proxy::RemoteAddr>()
                            .map(|r| r.0.to_string())
                            .unwrap_or_else(|| "unknown".to_string());
                        let accept_ts = now_ts();
                        ACCEPT_COUNT.fetch_add(1, Ordering::SeqCst);
                        emit_log_event(LogEntry {
                            id: format!("{}-proxy-accept", accept_ts),
                            timestamp: accept_ts,
                            level: LogLevel::Info,
                            message: format!("Proxy accept: inbound connection from {}", peer),
                        });

                        async move {
                            // Wrap in generic error handler: all errors return 502
                            match handle_proxy_request(client, sdk, settings, web_filter, req).await
                            {
                                Ok(res) => Ok::<_, http_mitm_proxy::default_client::Error>(res),
                                Err(e) => {
                                    let ts = now_ts();
                                    emit_log_event(LogEntry {
                                        id: format!("{}-proxy-err", ts),
                                        timestamp: ts,
                                        level: LogLevel::Warning,
                                        message: format!("Proxy warning: {}", e),
                                    });
                                    Ok::<_, http_mitm_proxy::default_client::Error>(
                                        error_response_502(),
                                    )
                                }
                            }
                        }
                    },
                ),
            )
            .await;

    match bind_result {
        Ok(server) => {
            proxy_alive.store(true, Ordering::SeqCst);
            let ts = now_ts();
            emit_log_event(LogEntry {
                id: format!("{}-proxy-ready", ts),
                timestamp: ts,
                level: LogLevel::Success,
                message: format!("Transparent TLS Proxy active on {}", addr),
            });

            tokio::select! {
                _ = server => {
                    let ts = now_ts();
                    emit_log_event(LogEntry {
                        id: format!("{}-proxy-exit", ts),
                        timestamp: ts,
                        level: LogLevel::Warning,
                        message: "Embedded proxy exited unexpectedly".to_string(),
                    });
                }
                _ = &mut stop_rx => {
                    let ts = now_ts();
                    emit_log_event(LogEntry {
                        id: format!("{}-proxy-shutdown", ts),
                        timestamp: ts,
                        level: LogLevel::Info,
                        message: "Embedded proxy shutting down".to_string(),
                    });
                }
            }
            proxy_alive.store(false, Ordering::SeqCst);
        }
        Err(e) => {
            proxy_alive.store(false, Ordering::SeqCst);
            let ts = now_ts();
            emit_log_event(LogEntry {
                id: format!("{}-proxy-bind-err", ts),
                timestamp: ts,
                level: LogLevel::Error,
                message: format!("Proxy bind failed on {}: {}", addr, e),
            });
        }
    }
}

// ── Host:port parsing helper ───────────────────────────────────────────────────

/// Extract an explicit port from a host string, handling bracketed IPv6 correctly.
/// Returns `None` when no explicit port is present (caller should fall back to scheme default).
fn extract_port_from_host(host: &str) -> Option<u16> {
    // Handle bracketed IPv6 `[::1]:443`
    if host.starts_with('[') {
        if let Some(idx) = host.rfind("]:") {
            return host[idx + 2..].parse().ok();
        }
        return None;
    }

    // Non-bracketed host: allow at most one `:` separating host and port
    if let Some(idx) = host.rfind(':') {
        let (host_part, port_part_with_colon) = host.split_at(idx);
        // If the host part itself contains another `:`, this is likely bare IPv6;
        // treat it as "no port".
        if host_part.contains(':') {
            return None;
        }
        let port_str = &port_part_with_colon[1..];
        if port_str.is_empty() {
            return None;
        }
        return port_str.parse().ok();
    }

    None
}

// ── Generic request handler ────────────────────────────────────────────────────

/// All request/response streams go through this single generic handler.
/// Centralizes error handling, timeout management, and protocol safety.
async fn handle_proxy_request(
    client: DefaultClient,
    sdk: Arc<RwLock<SdkRegistry>>,
    settings: Arc<RwLock<FirewallSettings>>,
    web_filter: Arc<super::web_filter::WebFilter>,
    req: http_mitm_proxy::hyper::Request<http_mitm_proxy::hyper::body::Incoming>,
) -> Result<http_mitm_proxy::hyper::Response<BoxBody<Bytes, DynErr>>, String> {
    // ── Validate request ────────────────────────────────────────────────────
    validate_request(&req)?;

    // Determine MAX_BODY and timeouts based on settings.
    // Full-response inspection is independent from log verbosity:
    // log_full_bodies only affects what is written to logs, while
    // inspect_full_responses decides how much of an intercepted body the
    // SDK rules actually get to see (streaming tail bypasses inspection).
    let (max_body, request_timeout, response_timeout) = {
        let settings_guard = settings.read().unwrap();
        let max =
            if settings_guard.log_full_bodies || settings_guard.tls_proxy.inspect_full_responses {
                usize::MAX
            } else {
                64 * 1024
            };
        let req_t = settings_guard.tls_proxy.request_timeout_secs;
        let res_t = settings_guard.tls_proxy.response_timeout_secs;
        (max, req_t, res_t)
    };

    let method = req.method().to_string();
    let uri = req.uri().clone();

    let host = if let Some(h) = uri.host() {
        h.to_string()
    } else {
        let host_header = req
            .headers()
            .get(http_mitm_proxy::hyper::header::HOST)
            .ok_or_else(|| "Request missing host in URI and missing Host header".to_string())?;

        let host_str = host_header
            .to_str()
            .map_err(|_| "Malformed Host header (invalid UTF-8)".to_string())?;

        let host_str = host_str.trim();
        if host_str.is_empty() {
            return Err("Empty Host header".to_string());
        }

        host_str.to_string()
    };

    let scheme = uri.scheme_str().unwrap_or("https").to_string();

    let port = uri.port_u16().unwrap_or_else(|| {
        if let Some(p) = extract_port_from_host(&host) {
            p
        } else if scheme == "http" {
            80
        } else {
            443
        }
    });

    // CIDR feeds the RuleAction::Block channel below (unified stop path).
    let clean_host = if host.starts_with('[') {
        if let Some(end) = host.find(']') {
            &host[1..end]
        } else {
            &host
        }
    } else if let Some(idx) = host.find(':') {
        &host[..idx]
    } else {
        &host
    }
    .trim();

    // ── Self-visit: serve the local status page (Burp-style) ──────────────
    // A browser pointed directly at the listener must get a local page, not
    // an upstream forward (forwarding 127.0.0.1:8877 upstream would dial the
    // proxy itself and loop). SDK/CIDR evaluation is skipped for this path.
    {
        let (cfg_host, cfg_port) = {
            let s = settings.read().unwrap();
            (s.tls_proxy.listen_host.clone(), s.tls_proxy.listen_port)
        };
        let self_host = clean_host.eq_ignore_ascii_case("127.0.0.1")
            || clean_host.eq_ignore_ascii_case("localhost")
            || clean_host == "::1"
            || clean_host.eq_ignore_ascii_case(&cfg_host);

        // Serve CRL whenever /ca.crl is requested (locally or intercepted)
        let path_str = uri.path();
        if path_str == "/ca.crl" || path_str.ends_with("/ca.crl") {
            if let Some(crl) = get_ca_crl() {
                return Ok(proxy_crl_response(crl));
            }
        }

        if port == cfg_port && self_host {
            return Ok(proxy_status_page(&format!("{}:{}", cfg_host, cfg_port)));
        }
    }

    let cidr_hit = if let Ok(ip) = clean_host.parse::<IpAddr>() {
        if web_filter.is_blocked_ip(ip) {
            let ts = now_ts();
            emit_log_event(LogEntry {
                id: format!("{}-attack", ts),
                timestamp: ts,
                level: LogLevel::Warning,
                message: format!(
                    "Attack detected by [CIDRBlacklist]: {} (Listed CIDR: {})",
                    host, ip
                ),
            });
            true
        } else {
            false
        }
    } else {
        false
    };

    let path_and_query = uri.path_and_query().map(|pq| pq.as_str()).unwrap_or("/");
    let path = path_and_query.to_string();
    let full_url = format!("{}://{}{}", scheme, host, path);

    let mut request_headers: HashMap<String, String> = HashMap::new();
    for (name, value) in req.headers().iter() {
        request_headers.insert(
            name.to_string(),
            value.to_str().unwrap_or("<binary>").to_string(),
        );
    }
    let user_agent = request_headers.get("user-agent").cloned();
    let content_type = request_headers.get("content-type").cloned();
    let referer = request_headers.get("referer").cloned();

    // ── Collect request body with timeout ───────────────────────────────────
    // Working-GUI parity: ALWAYS drain the body via collect(). Skipping the
    // read for GET/HEAD/OPTIONS leaves framing bytes (e.g. chunked) unread;
    // closing with unread data in the socket buffer makes Hyper emit TCP RST.
    let (parts, body) = req.into_parts();
    let req_content_length = request_headers.get("content-length").map(|s| s.as_str());
    let raw_body: Bytes = match tokio::time::timeout(
        adaptive_body_timeout(request_timeout, req_content_length),
        body.collect(),
    )
    .await
    {
        Ok(Ok(collected)) => collected.to_bytes(),
        Ok(Err(_)) => Bytes::new(),
        Err(_) => Bytes::new(),
    };
    let body_truncated = raw_body.len() > max_body;
    let body_bytes = if body_truncated {
        raw_body.slice(..max_body)
    } else {
        raw_body.clone()
    };

    let request_body = if body_bytes.is_empty() {
        None
    } else {
        Some(match String::from_utf8(body_bytes.to_vec()) {
            Ok(s) => s,
            Err(_) => body_bytes
                .iter()
                .map(|b| format!("{:02X}", b))
                .collect::<Vec<_>>()
                .join(" "),
        })
    };

    // Get client's port to lookup PID
    let client_port = parts
        .extensions
        .get::<http_mitm_proxy::RemoteAddr>()
        .map(|r| r.0.port())
        .unwrap_or(0);

    let mut resolved_pid = 0;
    let mut app_name = "hydradragonfirewall_proxy".to_string();
    let mut app_path = String::new();

    if client_port != 0 {
        if let Some(engine) = super::headless::engine() {
            if let Some(pid) = engine.app_manager.get_pid_for_port(client_port) {
                resolved_pid = pid;
                let info = engine.app_manager.info_cache.get_info(pid);
                app_name = info.name;
                app_path = info.path;
            }
        }
    }

    // ── Cloud Firewall Rule Evaluation (request) ─────────────────────────────
    let _ = &sdk;
    let truncate_utf8 = |s: &str, max_bytes: usize| -> String {
        if s.len() <= max_bytes {
            return s.to_string();
        }
        let mut end = max_bytes;
        while end > 0 && !s.is_char_boundary(end) {
            end -= 1;
        }
        s[..end].to_string()
    };
    let req_body_sample = request_body.as_deref().map(|s| truncate_utf8(s, 65_536));
    let (blocked, block_info, req_body_override) = if cidr_hit {
        (
            true,
            Some((
                "Firewall.CIDRBlacklist".to_string(),
                format!("Blocked malicious IP/CIDR {clean_host}"),
                "block".to_string(),
            )),
            None,
        )
    } else {
        let req_json = serde_json::json!({
            "protocol": scheme,
            "ip_proto": 6u8,
            "src_ip": "127.0.0.1",
            "dst_ip": "127.0.0.1",
            "src_port": client_port,
            "dst_port": port,
            "domain": host,
            "url": full_url,
            "http_method": method,
            "http_path": path,
            "http_user_agent": user_agent,
            "http_content_type": content_type,
            "http_referer": referer,
            "http_request_body": &req_body_sample,
        });
        let verdict =
            tokio::task::spawn_blocking(move || super::web_filter::query_cloud_firewall(&req_json))
                .await
                .ok()
                .flatten()
                .filter(|v| v.matched);
        let mut b = false;
        let mut info: Option<(String, String, String)> = None;
        let mut override_body: Option<String> = None;
        if let Some(v) = verdict {
            match v.action.as_str() {
                "block" | "terminate" | "quarantine" | "kill_and_remove" => {
                    b = true;
                    info = Some((v.rule_name, v.description, v.action));
                }
                "change_request_body" => override_body = v.change_request_body,
                "traffic_attack" => {
                    let is_info = v
                        .severity
                        .as_deref()
                        .is_some_and(|s| s.eq_ignore_ascii_case("informational"));
                    if !is_info {
                        let ts = now_ts();
                        emit_log_event(LogEntry {
                            id: format!("{}-proxy-attack", ts),
                            timestamp: ts,
                            level: LogLevel::Warning,
                            message: format!(
                                "Attack detected by [{}]: {}",
                                v.rule_name, v.description
                            ),
                        });
                    }
                }
                _ => {}
            }
        }
        (b, info, override_body)
    };

    if blocked {
        if let Some((rule, desc, action)) = block_info {
            crate::edr_feedback::report_url_or_network_threat(
                resolved_pid,
                &app_name,
                &app_path,
                &full_url,
                &rule,
                "firewall_proxy_url",
                &action,
                serde_json::json!({
                    "url": &full_url,
                    "scheme": &scheme,
                    "domain": clean_host,
                    "port": port,
                    "path": &path,
                    "http_method": &method,
                    "referer": &referer,
                    "user_agent": &user_agent,
                    "content_type": &content_type,
                    "rule": &rule,
                    "description": &desc,
                    "action": &action,
                    "stage": "request",
                }),
            );
        }
        return Err("Blocked by cloud firewall rule (request)".to_string());
    }

    // ── Apply request body override + ALWAYS rewrite headers ────────────────
    let mut req_parts = parts;

    // Rewrite URI to be absolute for hyper client
    let absolute_uri_str = format!("{}://{}{}", scheme, host, path);
    if let Ok(new_uri) = http_mitm_proxy::hyper::Uri::try_from(&absolute_uri_str) {
        req_parts.uri = new_uri;
    }

    // Strip Accept-Encoding so the upstream server sends plain text. This allows
    // our proxy to read/modify the body safely without breaking compression.
    req_parts
        .headers
        .remove(http_mitm_proxy::hyper::header::ACCEPT_ENCODING);

    let req_body_obj = if let Some(new_body) = req_body_override {
        let new_bytes = Bytes::from(new_body.into_bytes());
        update_request_content_length_header(&mut req_parts, new_bytes.len());
        Full::new(new_bytes)
    } else {
        // Use the FULL original body, not the truncated display version.
        // Don't inject Content-Length: 0 for bodiless GET/HEAD requests, as it can cause 400 Bad Request.
        if raw_body.len() > 0
            || req_parts.method != http_mitm_proxy::hyper::Method::GET
                && req_parts.method != http_mitm_proxy::hyper::Method::HEAD
        {
            update_request_content_length_header(&mut req_parts, raw_body.len());
        } else {
            req_parts
                .headers
                .remove(http_mitm_proxy::hyper::header::TRANSFER_ENCODING);
        }
        Full::new(raw_body)
    };
    // Kept for one retry on a stale pooled upstream connection (see below). The
    // body is fully buffered (`Full<Bytes>`), so cloning it is a refcount bump.
    let retry_idempotent = matches!(
        req_parts.method,
        http_mitm_proxy::hyper::Method::GET
            | http_mitm_proxy::hyper::Method::HEAD
            | http_mitm_proxy::hyper::Method::OPTIONS
    );
    let retry_request = if retry_idempotent {
        Some(http_mitm_proxy::hyper::Request::from_parts(
            req_parts.clone(),
            req_body_obj.clone(),
        ))
    } else {
        None
    };
    let req = http_mitm_proxy::hyper::Request::from_parts(req_parts, req_body_obj);

    // ── Forward upstream (matches working GUI proxy: no aggressive timeout) ──
    // The old working proxy does `client.send_request(req).await` with no
    // connect timeout and NEVER poisons a fallback cache on failure.
    // Auto-marking hosts as pinning-fallback on generic transport errors
    // (RST/10054/connection error) blackholes healthy domains for an hour,
    // so upstream failures only produce a 502 here. Real pinning bypasses
    // remain available via explicit user bypass_hosts configuration.
    // Bounded upstream call: an unbounded await here hangs silently
    // (no Proxy: line, no proxy-err) when the upstream path blackholes,
    // which looks exactly like a delivery failure in logs. Timeout turns
    // it into a visible error + 502 instead.
    let upstream_timeout = std::time::Duration::from_secs(request_timeout.max(1));
    let mut upstream_result =
        tokio::time::timeout(upstream_timeout, client.send_request(req)).await;

    // The upstream client keeps HTTP/2 (and HTTP/1 keep-alive) connections in a
    // pool. A server closes an idle connection or sends GOAWAY whenever it
    // likes; the pool only notices when the next request sent on that
    // connection fails ("http2 error", "connection closed"). A browser retries
    // such a request silently on a new connection; without the same retry the
    // user gets an occasional 502. The failed connection is no longer handed
    // out by the pool, so one retry runs on a fresh connection. Only requests
    // that are safe to repeat are retried.
    if let (Ok(Err(first_err)), Some(retry)) = (&upstream_result, retry_request) {
        if is_stale_upstream_connection_error(first_err) {
            let ts = now_ts();
            emit_log_event(LogEntry {
                id: format!("{}-proxy-retry", ts),
                timestamp: ts,
                level: LogLevel::Info,
                message: format!(
                    "Proxy: stale upstream connection ({}), retrying once: {}{}{}",
                    first_err, scheme, host, path
                ),
            });
            upstream_result =
                tokio::time::timeout(upstream_timeout, client.send_request(retry)).await;
        }
    }

    let (res, _) = match upstream_result {
        Ok(Ok(response)) => response,
        Ok(Err(e)) => {
            return Err(format!("Upstream failed: {}", e));
        }
        Err(_) => {
            return Err(format!(
                "Upstream timed out after {}s: {}{}{}",
                request_timeout.max(1),
                scheme,
                host,
                path
            ));
        }
    };

    // ── Capture response ────────────────────────────────────────────────────
    let status = res.status().as_u16();
    let mut response_headers: HashMap<String, String> = HashMap::new();
    for (name, value) in res.headers().iter() {
        response_headers.insert(
            name.to_string(),
            value.to_str().unwrap_or("<binary>").to_string(),
        );
    }

    // ── Collect response head + stream the rest ─────────────────────────────
    // Large bodies are never fully buffered: we read only the first `max_body`
    // bytes (head) for SDK inspection/display, then forward head + the remaining
    // upstream stream. This avoids response-body timeouts on big downloads.
    let (mut res_parts, mut res_body) = res.into_parts();
    let res_content_length = response_headers.get("content-length").map(|s| s.as_str());
    let head_timeout = adaptive_body_timeout(response_timeout, res_content_length);

    let mut raw_res_body: Vec<u8> = Vec::with_capacity(max_body.min(64 * 1024));
    let mut body_eof = false;
    let mut head_error: Option<String> = None;
    while raw_res_body.len() < max_body {
        match tokio::time::timeout(head_timeout, res_body.frame()).await {
            Ok(Some(Ok(frame))) => {
                if let Ok(data) = frame.into_data() {
                    raw_res_body.extend_from_slice(&data);
                }
            }
            Ok(Some(Err(e))) => {
                head_error = Some(format!("Response body read failed: {}", e));
                break;
            }
            Ok(None) => {
                body_eof = true;
                break;
            }
            Err(_) => {
                head_error = Some("Response body timeout".to_string());
                break;
            }
        }
    }

    if let Some(err) = head_error {
        return Err(err);
    }

    let raw_res_body = Bytes::from(raw_res_body);
    let res_body_truncated = !body_eof || raw_res_body.len() > max_body;
    let res_body_bytes = if res_body_truncated {
        raw_res_body.slice(..max_body)
    } else {
        raw_res_body.clone()
    };

    let content_encoding = response_headers.get("content-encoding").map(|s| s.as_str());
    let decompressed_bytes = decompress_payload(&res_body_bytes, content_encoding, max_body);
    let bytes_for_inspection = decompressed_bytes.as_deref().unwrap_or(&res_body_bytes);

    let response_body = if bytes_for_inspection.is_empty() {
        None
    } else {
        Some(match String::from_utf8(bytes_for_inspection.to_vec()) {
            Ok(s) => s,
            Err(_) => bytes_for_inspection
                .iter()
                .take(1024)
                .map(|b| format!("{:02X}", b))
                .collect::<Vec<_>>()
                .join(" "),
        })
    };

    // ── Cloud Firewall Rule Evaluation (response) ────────────────────────────
    let (resp_blocked, resp_block_info, resp_body_override) =
        if let Some(ref body_str) = response_body {
            let resp_body_sample = truncate_utf8(body_str, 65_536);
            let resp_json = serde_json::json!({
                "protocol": scheme,
                "ip_proto": 6u8,
                "src_ip": "127.0.0.1",
                "dst_ip": "127.0.0.1",
                "src_port": client_port,
                "dst_port": port,
                "domain": host,
                "url": full_url,
                "http_method": method,
                "http_path": path,
                "http_user_agent": user_agent,
                "http_content_type": content_type,
                "http_referer": referer,
                "http_request_body": &req_body_sample,
                "http_response_body": resp_body_sample,
            });
            let verdict = tokio::task::spawn_blocking(move || {
                super::web_filter::query_cloud_firewall(&resp_json)
            })
            .await
            .ok()
            .flatten()
            .filter(|v| v.matched);
            let mut b = false;
            let mut info: Option<(String, String, String)> = None;
            let mut override_body: Option<String> = None;
            if let Some(v) = verdict {
                match v.action.as_str() {
                    "block" | "terminate" | "quarantine" | "kill_and_remove" => {
                        b = true;
                        info = Some((v.rule_name, v.description, v.action));
                    }
                    "change_response_body" => override_body = v.change_response_body,
                    "traffic_attack" => {
                        let is_info = v
                            .severity
                            .as_deref()
                            .is_some_and(|s| s.eq_ignore_ascii_case("informational"));
                        if !is_info {
                            let ts = now_ts();
                            emit_log_event(LogEntry {
                                id: format!("{}-proxy-attack", ts),
                                timestamp: ts,
                                level: LogLevel::Warning,
                                message: format!(
                                    "Attack detected by [{}]: {}",
                                    v.rule_name, v.description
                                ),
                            });
                        }
                    }
                    _ => {}
                }
            }
            (b, info, override_body)
        } else {
            (false, None, None)
        };

    if resp_blocked {
        if let Some((rule, desc, action)) = resp_block_info {
            let resp_ctype = response_headers.get("content-type").cloned();
            let content_disp = response_headers.get("content-disposition").cloned();
            let redirect_loc = response_headers.get("location").cloned();
            crate::edr_feedback::report_url_or_network_threat(
                resolved_pid,
                &app_name,
                &app_path,
                &full_url,
                &rule,
                "firewall_proxy_url",
                &action,
                serde_json::json!({
                    "url": &full_url,
                    "scheme": &scheme,
                    "domain": clean_host,
                    "port": port,
                    "path": &path,
                    "http_method": &method,
                    "status": status,
                    "referer": &referer,
                    "user_agent": &user_agent,
                    "content_type": resp_ctype,
                    "content_disposition": content_disp,
                    "content_length": res_content_length.and_then(|s| s.trim().parse::<u64>().ok()),
                    "redirect_location": redirect_loc,
                    "rule": &rule,
                    "description": &desc,
                    "action": &action,
                    "stage": "response",
                }),
            );
        }
        return Err("Blocked by cloud firewall rule (response)".to_string());
    }

    let content_disp = response_headers
        .get("content-disposition")
        .cloned()
        .unwrap_or_default();
    let redirect_location = response_headers.get("location").cloned();
    let resp_ctype = response_headers
        .get("content-type")
        .map(|s| {
            s.split(';')
                .next()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase()
        })
        .unwrap_or_default();
    let path_no_q = path.split('?').next().unwrap_or(&path).to_ascii_lowercase();
    let is_download = if (200..300).contains(&status) {
        let disp_lower = content_disp.to_ascii_lowercase();
        const DOWNLOAD_CTYPES: &[&str] = &[
            "application/octet-stream",
            "application/x-msdownload",
            "application/x-dosexec",
            "application/x-msi",
            "application/zip",
            "application/x-zip-compressed",
            "application/x-7z-compressed",
            "application/x-rar-compressed",
            "application/vnd.ms-cab-compressed",
            "application/x-iso9660-image",
            "application/pdf",
            "application/hta",
        ];
        const DOWNLOAD_EXTS: &[&str] = &[
            ".exe", ".dll", ".sys", ".msi", ".msp", ".ps1", ".psm1", ".bat", ".cmd", ".vbs",
            ".vbe", ".js", ".jse", ".hta", ".scr", ".iso", ".vhd", ".vhdx", ".img", ".zip", ".rar",
            ".7z", ".cab", ".lnk",
        ];
        disp_lower.contains("attachment")
            || disp_lower.contains("filename=")
            || DOWNLOAD_CTYPES.iter().any(|c| resp_ctype == *c)
            || DOWNLOAD_EXTS.iter().any(|ext| path_no_q.ends_with(ext))
    } else {
        false
    };

    if is_download
        && body_eof
        && bytes_for_inspection.len() >= 16
        && bytes_for_inspection.len() <= 16 * 1024 * 1024
    {
        let dl_name = extract_filename_from_disposition(&content_disp)
            .or_else(|| {
                path_no_q
                    .rsplit('/')
                    .next()
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
            })
            .unwrap_or_else(|| "download.bin".to_string());
        let payload_magic = detect_payload_magic(bytes_for_inspection);
        let payload_size = bytes_for_inspection.len() as u64;
        let parsed_clen = res_content_length.and_then(|s| s.trim().parse::<u64>().ok());
        let scan_buf = bytes_for_inspection.to_vec();
        let dl_name_bg = dl_name.clone();
        if let Ok(Some(scan_hit)) = tokio::task::spawn_blocking(move || {
            super::web_filter::scan_bytes_with_cloud(&scan_buf, &dl_name_bg)
        })
        .await
        {
            let rich_details = serde_json::json!({
                "url": &full_url,
                "scheme": &scheme,
                "domain": clean_host,
                "port": port,
                "path": &path,
                "http_method": &method,
                "status": status,
                "referer": &referer,
                "user_agent": &user_agent,
                "content_type": (!resp_ctype.is_empty()).then_some(&resp_ctype),
                "content_disposition": (!content_disp.is_empty()).then_some(&content_disp),
                "content_length": parsed_clen.unwrap_or(payload_size),
                "redirect_location": &redirect_location,
                "file_name": &dl_name,
                "sha256": &scan_hit.sha256,
                "payload_sha256": &scan_hit.sha256,
                "payload_size": payload_size,
                "payload_magic": &payload_magic,
                "verdict": &scan_hit.verdict,
                "payload_verdict": &scan_hit.verdict,
                "payload_threat": &scan_hit.threat_name,
                "detections": &scan_hit.detections,
                "score": scan_hit.score,
                "reason": &scan_hit.reason,
                "action": "block",
                "process_name": &app_name,
                "exe_path": &app_path,
                "pid": (resolved_pid > 0).then_some(resolved_pid),
                "stage": "download_scan",
            });
            crate::edr_feedback::report_url_or_network_threat(
                resolved_pid,
                &app_name,
                &app_path,
                &full_url,
                &scan_hit.threat_name,
                "firewall_proxy_download",
                "block",
                rich_details.clone(),
            );
            if !scan_hit.sha256.is_empty() {
                let sample = (bytes_for_inspection.len() <= crate::edr_feedback::MAX_SAMPLE_BYTES)
                    .then(|| bytes_for_inspection.to_vec());
                crate::edr_feedback::report_threat_async(
                    crate::edr_feedback::ThreatReport {
                        sha256: scan_hit.sha256,
                        file_name: dl_name,
                        original_path: full_url.clone(),
                        detection: scan_hit.threat_name.clone(),
                        source: "firewall_proxy_download".to_string(),
                        pid: (resolved_pid > 0).then_some(resolved_pid),
                        details: rich_details,
                    },
                    sample,
                );
            }
            return Err(format!(
                "Blocked malicious download [{}]: {}",
                scan_hit.threat_name, full_url
            ));
        }
    }

    // ── Apply response body override + ALWAYS rewrite headers ────────────────
    let res_body_obj: BoxBody<Bytes, DynErr> = if let Some(new_body) = resp_body_override {
        let new_bytes = Bytes::from(new_body.into_bytes());
        res_parts
            .headers
            .remove(http_mitm_proxy::hyper::header::CONTENT_ENCODING);
        if !is_bodiless_status(status) {
            update_content_length_header(&mut res_parts, new_bytes.len());
        } else {
            res_parts
                .headers
                .remove(http_mitm_proxy::hyper::header::CONTENT_LENGTH);
            res_parts
                .headers
                .remove(http_mitm_proxy::hyper::header::TRANSFER_ENCODING);
        }
        boxed_full(new_bytes)
    } else if !body_eof {
        // Large body: keep the upstream Content-Length (head + remaining stream
        // still total the original body length); remove Transfer-Encoding so hyper
        // recomputes framing for the streamed body.
        res_parts
            .headers
            .remove(http_mitm_proxy::hyper::header::TRANSFER_ENCODING);
        if is_bodiless_status(status) {
            res_parts
                .headers
                .remove(http_mitm_proxy::hyper::header::CONTENT_LENGTH);
        }
        HeadThenStream {
            head: raw_res_body.clone(),
            head_pos: 0,
            rest: Some(res_body),
        }
        .boxed()
    } else {
        // Use the FULL original body, not the truncated display version
        if !is_bodiless_status(status) {
            update_content_length_header(&mut res_parts, raw_res_body.len());
        } else {
            res_parts
                .headers
                .remove(http_mitm_proxy::hyper::header::CONTENT_LENGTH);
            res_parts
                .headers
                .remove(http_mitm_proxy::hyper::header::TRANSFER_ENCODING);
        }
        boxed_full(raw_res_body)
    };

    // ── Emit activity log ────────────────────────────────────────────────────
    // log_full_bodies=true appends the (already fully buffered) request and
    // response bodies to the line so the flag has a visible effect. Bodies
    // are capped per line so a huge download cannot blow up the jsonl log.
    fn clip_body(s: &str) -> String {
        const CAP: usize = 16 * 1024;
        if s.len() > CAP {
            format!("{}…[truncated {} bytes]", &s[..CAP], s.len() - CAP)
        } else {
            s.to_string()
        }
    }
    let ts = now_ts();
    let (show_blocked_http_only, log_bodies) = {
        let s = settings.read().unwrap();
        (s.show_blocked_http_inspector_only, s.log_full_bodies)
    };
    if !show_blocked_http_only {
        let mut message = format!("Proxy: {} {}:{}{} → {}", method, host, port, path, status);
        if log_bodies {
            if let Some(ref b) = request_body {
                message.push_str(&format!(" | req_body={}", clip_body(b)));
            }
            if let Some(ref b) = response_body {
                message.push_str(&format!(" | res_body={}", clip_body(b)));
            }
        }
        emit_log_event(LogEntry {
            id: format!("{}-intercept-{}-{}", ts, host, port),
            timestamp: ts,
            level: LogLevel::Info,
            message,
        });
    }

    let flow_proc_name = std::path::Path::new(&app_path)
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or(&app_name)
        .to_string();
    super::engine::enqueue_network_flow(crate::edr_feedback::NetworkFlowRecord {
        timestamp: ts,
        pid: resolved_pid,
        process_name: flow_proc_name,
        src_ip: "127.0.0.1".to_string(),
        src_port: client_port,
        dst_ip: clean_host.to_string(),
        dst_port: port,
        protocol: if scheme.eq_ignore_ascii_case("https") {
            "HTTPS".to_string()
        } else {
            "HTTP".to_string()
        },
        hostname: Some(clean_host.to_string()),
        dns_query: None,
        url: Some(full_url.clone()),
        http_method: Some(method.clone()),
        ja3: None,
        ja3s: None,
    });

    if resolved_pid != 0 {
        let sec_flag = if scheme.eq_ignore_ascii_case("https") {
            1
        } else {
            0
        };
        let req_line = format!(
            "HTTP_REQ:{}|{}|{}|{}|{}|{}\n",
            resolved_pid,
            super::engine::sanitize_hydranet_field(clean_host).replace('|', "_"),
            port,
            sec_flag,
            super::engine::sanitize_hydranet_field(&method).replace('|', "_"),
            super::engine::sanitize_hydranet_field(&full_url),
        );
        super::engine::send_global_hydranet_line(req_line);
    }

    if is_download {
        crate::telemetry_stream::submit_structured(
            "FILE_DOWNLOADED",
            Some(resolved_pid),
            Some(app_path.clone()),
            Some(format!("{} {}", method, full_url)),
            serde_json::json!({
                "url": full_url,
                "hostname": clean_host,
                "http_method": method,
                "status": status,
                "content_type": resp_ctype,
                "content_disposition": content_disp,
                "content_length": res_content_length,
                "source": "tls_proxy",
            }),
        );
    }

    if !app_path.is_empty() {
        let details = format!("HTTP {} {} [Status: {}]", method, full_url, status);
        super::engine::FirewallEngine::send_behavior_event(&app_path, &details);
    }

    Ok(http_mitm_proxy::hyper::Response::from_parts(
        res_parts,
        res_body_obj,
    ))
}

fn extract_filename_from_disposition(disp: &str) -> Option<String> {
    if disp.is_empty() {
        return None;
    }
    for part in disp.split(';') {
        let p = part.trim();
        let lower = p.to_ascii_lowercase();
        let raw_val = if let Some(rest) = lower.strip_prefix("filename*=") {
            let orig_rest = &p[p.len() - rest.len()..];
            orig_rest
                .split("''")
                .nth(1)
                .unwrap_or(orig_rest)
                .trim_matches('"')
        } else if let Some(rest) = lower.strip_prefix("filename=") {
            p[p.len() - rest.len()..].trim().trim_matches('"')
        } else {
            continue;
        };
        let sanitized = raw_val
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or("")
            .trim()
            .to_string();
        if !sanitized.is_empty() {
            return Some(sanitized);
        }
    }
    None
}

fn detect_payload_magic(bytes: &[u8]) -> String {
    if bytes.starts_with(b"MZ") {
        "PE/DOS Executable (MZ)".to_string()
    } else if bytes.starts_with(b"PK\x03\x04") || bytes.starts_with(b"PK\x05\x06") {
        "ZIP Archive / OpenXML (PK)".to_string()
    } else if bytes.starts_with(b"%PDF-") {
        "PDF Document".to_string()
    } else if bytes.starts_with(b"\x7fELF") {
        "ELF Binary".to_string()
    } else if bytes.starts_with(b"7z\xBC\xAF\x27\x1C") {
        "7-Zip Archive".to_string()
    } else if bytes.starts_with(b"Rar!\x1A\x07") {
        "RAR Archive".to_string()
    } else if bytes.starts_with(b"MSCF") {
        "Microsoft CAB Archive".to_string()
    } else if bytes.starts_with(b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1") {
        "MSI / OLE2 Compound Binary".to_string()
    } else if bytes.starts_with(b"\x4C\x00\x00\x00\x01\x14\x02\x00") {
        "Windows Shortcut (LNK)".to_string()
    } else {
        let head: String = bytes
            .iter()
            .take(8)
            .map(|b| format!("{:02X}", b))
            .collect::<Vec<_>>()
            .join(" ");
        format!("Binary ({head})")
    }
}
