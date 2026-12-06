pub mod engine;

mod ffi;
pub mod file_magic;
pub mod headless;
pub mod http_parser;
pub mod proxy;
pub mod quarantine;
pub mod sdk;
pub mod tls_parser;
pub mod web_filter;

use self::engine::{FirewallEngine, LogEntry, LogLevel, emit_log_event};
use std::sync::Arc;

/// Headless in-process entry point. Registers the single engine instance,
/// starts packet capture, and blocks forever.
pub fn run() {
    println!("--- HydraDragon Firewall Booting (headless in-process) ---");

    let engine = Arc::new(FirewallEngine::new());
    if !headless::register(Arc::clone(&engine)) {
        // emit_log_event, never eprintln (no console on a service).
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        emit_log_event(LogEntry {
            id: format!("{}-already-registered", now),
            timestamp: now,
            level: LogLevel::Warning,
            message: "HydraDragon Firewall: engine is already registered.".to_string(),
        });
        return;
    }

    emit_log_event(LogEntry {
        id: "startup-0".to_string(),
        timestamp: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64,
        level: LogLevel::Info,
        message: "--- HydraDragon Firewall Starting ---".to_string(),
    });

    engine.start();

    // Keep the process alive; engine lifecycle is driven by headless::unregister_and_stop().
    loop {
        std::thread::sleep(std::time::Duration::from_secs(3600));
    }
}
