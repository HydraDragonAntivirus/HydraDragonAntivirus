//! Tunnel keepalive self-ping.
//!
//! `api.viruskov.com` rides a Cloudflare Tunnel (cloudflared on the VPS, QUIC
//! by default). Idle tunnel connections get pruned on the way - NAT tables on
//! the VPS, the edge side - and the first request through a cold connection
//! can stall for many seconds before it is delivered. An uptime monitor with
//! a short timeout then aborts its own request and cloudflared logs
//! `Incoming request ended abruptly: context canceled` for `/health`, even
//! though the origin answered instantly the moment it was reached.
//!
//! This module pings our own public health endpoint every 60 s, which keeps
//! one warm tunnel path alive so real requests (and monitors) practically
//! never land in a cold window. Strictly read-only (`GET /health`, no auth,
//! no side effects) and quiet by design: only *repeated* failures are
//! logged, so this never pollutes the log stream it is protecting.

use std::time::Duration;

/// Our own public health endpoint, through the tunnel: the request must walk
/// the full path (edge -> tunnel -> origin) for the warm-up to have an effect,
/// so this cannot be `127.0.0.1` even though the caller *is* the origin.
const SELF_PING_URL: &str = "https://api.viruskov.com/health";

/// Warm-up cadence: comfortably below the NAT idle windows we have observed
/// (~2 min in the wild), without making a dent in bandwidth (~2 KB/min).
const PING_INTERVAL: Duration = Duration::from_secs(60);

/// Give the cold window room to be *measured* instead of racing it.
const PING_TIMEOUT: Duration = Duration::from_secs(30);

/// Consecutive failures before the first log line (a single hiccup is noise).
const FAILURES_BEFORE_LOG: u32 = 3;

pub fn spawn() {
    tokio::spawn(async move {
        let client = match reqwest::Client::builder()
            .timeout(PING_TIMEOUT)
            .user_agent(concat!(
                "multron-server-keepalive/",
                env!("CARGO_PKG_VERSION")
            ))
            .redirect(reqwest::redirect::Policy::none())
            .build()
        {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!("[keepalive] HTTP client unavailable, self-ping disabled: {e}");
                return;
            }
        };
        let mut consecutive_failures: u32 = 0;
        loop {
            match client.get(SELF_PING_URL).send().await {
                Ok(resp) if resp.status().is_success() => {
                    if consecutive_failures >= FAILURES_BEFORE_LOG {
                        tracing::warn!(
                            "[keepalive] tunnel healthy again after {consecutive_failures} failed self-pings"
                        );
                    }
                    consecutive_failures = 0;
                }
                Ok(resp) => {
                    consecutive_failures += 1;
                    if consecutive_failures == FAILURES_BEFORE_LOG {
                        tracing::warn!(
                            "[keepalive] self-ping to {SELF_PING_URL} keeps failing: HTTP {} ({} in a row)",
                            resp.status(),
                            consecutive_failures
                        );
                    }
                }
                Err(e) => {
                    consecutive_failures += 1;
                    if consecutive_failures == FAILURES_BEFORE_LOG {
                        tracing::warn!(
                            "[keepalive] self-ping to {SELF_PING_URL} keeps failing: {e} ({} in a row); \
                             tunnel may be cold - cloudflared will be logging canceled requests",
                            consecutive_failures
                        );
                    }
                }
            }
            tokio::time::sleep(PING_INTERVAL).await;
        }
    });
}
