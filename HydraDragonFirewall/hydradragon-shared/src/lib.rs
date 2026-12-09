/// Shared types and constants for HydraDragon Firewall
/// This lightweight crate contains only serializable types with no platform-specific dependencies,
/// making it suitable for both native and WASM targets.
use serde::{Deserialize, Serialize};

/// Quarantine directory path (shared constant)
pub const QUARANTINE_PATH: &str = r"C:\ProgramData\HydraDragonQuarantine";

/// Default certificate installation consent (true = automatic installation enabled by default)
pub const DEFAULT_CERT_INSTALL_CONSENT: bool = true;

/// Default TLS proxy listen host
pub const DEFAULT_TLS_LISTEN_HOST: &str = "127.0.0.1";

/// Default TLS proxy listen port
pub const DEFAULT_TLS_LISTEN_PORT: u16 = 8877;

/// Default QUIC blocking setting
pub const DEFAULT_BLOCK_QUIC_UDP_443: bool = false;

/// Default auto-start setting for TLS proxy
pub const DEFAULT_TLS_AUTO_START: bool = true;

/// Default handshake timeout in milliseconds
pub const DEFAULT_HANDSHAKE_TIMEOUT_MS: u64 = 5000;

/// Default request timeout in seconds
pub const DEFAULT_REQUEST_TIMEOUT_SECS: u64 = 30;

/// Default response timeout in seconds
pub const DEFAULT_RESPONSE_TIMEOUT_SECS: u64 = 30;

/// Helper function for serde default - returns true for cert_install_consent
fn default_cert_install_consent() -> bool {
    DEFAULT_CERT_INSTALL_CONSENT
}

/// Helper function for serde default - returns default listen host
fn default_listen_host() -> String {
    DEFAULT_TLS_LISTEN_HOST.to_string()
}

/// Helper function for serde default - returns default listen port
fn default_listen_port() -> u16 {
    DEFAULT_TLS_LISTEN_PORT
}

/// Helper function for serde default - returns true for block_quic_udp_443
fn default_block_quic_udp_443() -> bool {
    DEFAULT_BLOCK_QUIC_UDP_443
}

/// Helper function for serde default - returns true for auto_start
fn default_auto_start() -> bool {
    DEFAULT_TLS_AUTO_START
}

/// Helper function for serde default - returns default handshake timeout
fn default_handshake_timeout_ms() -> u64 {
    DEFAULT_HANDSHAKE_TIMEOUT_MS
}

/// Helper function for serde default - returns default request timeout
fn default_request_timeout_secs() -> u64 {
    DEFAULT_REQUEST_TIMEOUT_SECS
}

/// Helper function for serde default - returns default response timeout
fn default_response_timeout_secs() -> u64 {
    DEFAULT_RESPONSE_TIMEOUT_SECS
}

/// TLS inspection mode
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TlsInspectionMode {
    /// Only capture TLS metadata (SNI, certificates) without decryption
    MetadataOnly,
    /// Transparent TLS Proxy/Inspector with decryption via the transparent network layers.
    TlsProxy,
}

impl Default for TlsInspectionMode {
    fn default() -> Self {
        Self::TlsProxy
    }
}

/// TLS proxy configuration
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct TlsProxyConfig {
    pub mode: TlsInspectionMode,
    #[serde(default = "default_listen_host")]
    pub listen_host: String,
    #[serde(default = "default_listen_port")]
    pub listen_port: u16,
    #[serde(default = "default_block_quic_udp_443")]
    pub block_quic_udp_443: bool,
    /// Whether to auto-start the embedded proxy when the firewall starts.
    #[serde(default = "default_auto_start")]
    pub auto_start: bool,
    /// Whether to MITM intercept all port 443 traffic (true) or only monitored sites (false). Default false.
    #[serde(default = "default_mitm_all_traffic")]
    pub mitm_all_traffic: bool,
    /// Monitored host patterns when mitm_all_traffic is false.
    #[serde(default = "default_monitored_hosts")]
    pub monitored_hosts: Vec<String>,
    #[serde(default = "default_bypass_hosts")]
    pub bypass_hosts: Vec<String>,
    /// Whether full MITM interception also ignores the user's bypass_hosts
    /// list. Default false: the bypass list wins even under mitm_all_traffic
    /// (its original purpose - exempting certificate-pinned apps). Set true to
    /// make mitm_all_traffic literally intercept everything; the pinning
    /// fallback cache is still honored either way. Meaningless while
    /// mitm_all_traffic is off: in targeted mode the bypass list is the opt-out
    /// and always wins.
    #[serde(default)]
    pub ignore_bypass_hosts: bool,
    /// Whether user has consented to certificate installation for transparent TLS proxy interception.
    /// If false, certificates will not be automatically installed.
    #[serde(default = "default_cert_install_consent")]
    pub cert_install_consent: bool,
    #[serde(default = "default_handshake_timeout_ms")]
    pub handshake_timeout_ms: u64,
    #[serde(default = "default_request_timeout_secs")]
    pub request_timeout_secs: u64,
    #[serde(default = "default_response_timeout_secs")]
    pub response_timeout_secs: u64,
    #[serde(default)]
    pub show_blocked_only: bool,
    /// Whether intercepted response bodies are fully buffered and inspected
    /// by SDK rules (true) or only the head is inspected while the tail
    /// streams through untouched (false, default). Independent from
    /// log_full_bodies, which only controls log verbosity.
    #[serde(default)]
    pub inspect_full_responses: bool,
}

fn default_mitm_all_traffic() -> bool {
    false
}

fn default_monitored_hosts() -> Vec<String> {
    // Host list is managed exclusively in firewall-rules/monitored_sites.yaml.
    // Do not add defaults here to avoid duplication.
    Vec::new()
}

/// Own-stack hosts that must never pass through the MITM proxy. Used as the
/// serde default and re-merged into every loaded settings file (see
/// FirewallEngine::load_settings), so a saved file without them - or one
/// emptied by hand - cannot silently intercept traffic to:
/// - the edrsvc GUI RPC server and our own TLS proxy listener (loop traffic),
/// - the VirusKov EDR cloud and the Comodo FLS cloud,
/// - WinVerifyTrust's certificate chain building fetches (the Microsoft root
///   list update endpoints) and the signer chain's revocation mirrors: a MITM
///   in front of those fails every Authenticode check, and with trust failing
///   closed that turns into "everything is unknown".
pub fn default_bypass_hosts() -> Vec<String> {
    vec![
        "127.0.0.1:5890".to_string(), // edrsvc GUI RPC server
        "127.0.0.1:8877".to_string(), // our own TLS proxy listener
        "api.viruskov.com".to_string(), // EDR / multron cloud
        "fls.security.comodo.com".to_string(), // Comodo FLS cloud
        "ctldl.windowsupdate.com".to_string(), // Authenticode root list update
        "www.download.windowsupdate.com".to_string(),
        "*.comodoca.com".to_string(), // signer chain OCSP/CRL mirrors
        "*.sectigo.com".to_string(),
    ]
}

impl Default for TlsProxyConfig {
    fn default() -> Self {
        Self {
            mode: TlsInspectionMode::TlsProxy,
            listen_host: DEFAULT_TLS_LISTEN_HOST.to_string(),
            listen_port: DEFAULT_TLS_LISTEN_PORT,
            block_quic_udp_443: DEFAULT_BLOCK_QUIC_UDP_443,
            auto_start: DEFAULT_TLS_AUTO_START,
            mitm_all_traffic: default_mitm_all_traffic(),
            monitored_hosts: default_monitored_hosts(),
            bypass_hosts: default_bypass_hosts(),
            ignore_bypass_hosts: false,
            cert_install_consent: DEFAULT_CERT_INSTALL_CONSENT,
            handshake_timeout_ms: DEFAULT_HANDSHAKE_TIMEOUT_MS,
            request_timeout_secs: DEFAULT_REQUEST_TIMEOUT_SECS,
            response_timeout_secs: DEFAULT_RESPONSE_TIMEOUT_SECS,
            show_blocked_only: false,
            inspect_full_responses: false,
        }
    }
}
