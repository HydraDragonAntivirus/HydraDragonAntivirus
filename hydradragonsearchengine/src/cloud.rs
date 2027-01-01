//! Cloud mode: VirusKov (`api.viruskov.com/api/v1`) lookups and sample upload.
//!
//! Endpoints (the same ones the VirusKov web scanner calls):
//!   GET  /stats/ping          - API liveness
//!   POST /scan/url            - { url, content, content_status } -> verdict JSON
//!   POST /scan/file           - { sha256, filename, size, content_b64, verdict }
//!
//! The API is optional: when it is down or unreachable every call returns an
//! error string and the caller simply keeps working locally (the scan disables
//! cloud calls for the rest of the run after a transport failure so a dead API
//! cannot slow the scanner down).

use serde_json::json;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

pub struct CloudClient {
    base: String,
    enabled: AtomicBool,
    agent: ureq::Agent,
}

impl CloudClient {
    pub fn new(base: &str) -> CloudClient {
        CloudClient {
            base: base.trim_end_matches('/').to_string(),
            enabled: AtomicBool::new(true),
            agent: ureq::AgentBuilder::new()
                .timeout_connect(Duration::from_secs(8))
                .timeout_read(Duration::from_secs(25))
                .user_agent("HydraDragonAntivirusSearchEngine/0.2 (Rust CLI)")
                .build(),
        }
    }

    pub fn base(&self) -> &str {
        &self.base
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::Relaxed)
    }

    pub fn disable(&self) {
        self.enabled.store(false, Ordering::Relaxed);
    }

    fn post_json(&self, path: &str, body: &serde_json::Value) -> Result<serde_json::Value, String> {
        let url = format!("{}{}", self.base, path);
        let payload = serde_json::to_string(body).map_err(|e| e.to_string())?;
        let resp = self
            .agent
            .post(&url)
            .set("content-type", "application/json")
            .send_string(&payload);
        match resp {
            Ok(r) => {
                let text = r.into_string().unwrap_or_default();
                Ok(serde_json::from_str(&text).unwrap_or_else(|_| json!({ "raw": text })))
            }
            Err(ureq::Error::Status(code, r)) => {
                let text = r.into_string().unwrap_or_default();
                // 5xx / 404 = the service is unavailable, stop hammering it.
                if code >= 500 || code == 404 {
                    self.disable();
                }
                Err(format!("HTTP {code}: {}", text.chars().take(200).collect::<String>()))
            }
            Err(e) => {
                self.disable();
                Err(format!("transport error: {e}"))
            }
        }
    }

    pub fn ping(&self) -> Result<String, String> {
        let url = format!("{}/stats/ping", self.base);
        match self.agent.get(&url).call() {
            Ok(r) => Ok(r.into_string().unwrap_or_default()),
            Err(ureq::Error::Status(code, r)) => Err(format!(
                "HTTP {code}: {}",
                r.into_string().unwrap_or_default().chars().take(200).collect::<String>()
            )),
            Err(e) => Err(format!("transport error: {e}")),
        }
    }

    /// Ask VirusKov about a URL (optionally with the page content we fetched).
    pub fn scan_url(&self, url: &str, content: Option<&str>) -> Result<serde_json::Value, String> {
        if !self.is_enabled() {
            return Err("cloud disabled for this run".to_string());
        }
        let body = json!({
            "url": url,
            "content": content.map(|c| c.chars().take(1024 * 1024).collect::<String>()),
            "content_status": null,
        });
        self.post_json("/scan/url", &body)
    }

    /// Upload a collected sample to VirusKov.
    pub fn upload_sample(
        &self,
        sha256: &str,
        filename: &str,
        verdict: &str,
        source_ip: &str,
        bytes: &[u8],
    ) -> Result<serde_json::Value, String> {
        if !self.is_enabled() {
            return Err("cloud disabled for this run".to_string());
        }
        let body = json!({
            "sha256": sha256,
            "filename": filename,
            "size": bytes.len(),
            "verdict": verdict,
            "source_ip": source_ip,
            "reporter": crate::samples::REPORTER,
            "content_b64": base64(bytes),
        });
        self.post_json("/scan/file", &body)
    }
}

/// Small dependency-free base64 encoder (standard alphabet, with padding).
pub fn base64(data: &[u8]) -> String {
    const ALPHABET: &[u8; 64] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(ALPHABET[((n >> 18) & 63) as usize] as char);
        out.push(ALPHABET[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 {
            ALPHABET[((n >> 6) & 63) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            ALPHABET[(n & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_matches_known_values() {
        assert_eq!(base64(b""), "");
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foo"), "Zm9v");
        assert_eq!(base64(b"foobar"), "Zm9vYmFy");
    }
}
