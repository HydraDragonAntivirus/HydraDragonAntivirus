use crate::config::Config;
use crate::globals;

use crate::utils::resolve_process_path;
use chrono::Local;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use winreg::RegKey;

use winreg::enums::*;

#[derive(Debug, Clone, Default)]
pub struct SystemReport {
    pub timestamp: String,
    pub hostname: String,
    pub os_version: String,
    pub startups: Vec<StartupEntry>,
    pub services: Vec<ServiceEntry>,
    pub scheduled_tasks: Vec<ScheduledTaskEntry>,
    pub persistence_entries: Vec<PersistenceEntry>,
    pub hosts_entries: Vec<String>,
    pub running_processes: Vec<RunningProcessEntry>,
    pub monitored_processes: Vec<ProcessSnapshot>,
    pub av_status: AVIntegrationStatus,
    pub network_listeners: Vec<NetworkListener>,
    pub kernel_drivers: Vec<DriverEntry>,
    pub browser_extensions: Vec<ExtensionEntry>,
    pub rootkit_findings: Vec<RootkitEntry>,
}

#[derive(Debug, Clone)]
pub struct StartupEntry {
    pub location: String,
    pub name: String,
    pub command: String,
    pub file_info: String,
}

#[derive(Debug, Clone)]
pub struct ServiceEntry {
    pub name: String,
    pub display_name: String,
    pub path: String,
    pub start_type: String,
    pub file_info: String,
}

#[derive(Debug, Clone)]
pub struct ScheduledTaskEntry {
    pub task_path: String,
    pub command: String,
    pub arguments: String,
    pub enabled: bool,
    pub file_info: String,
}

#[derive(Debug, Clone)]
pub struct PersistenceEntry {
    pub category: String,
    pub location: String,
    pub name: String,
    pub value: String,
    pub file_info: String,
}

#[derive(Debug, Clone)]
pub struct RunningProcessEntry {
    pub pid: u32,
    pub ppid: u32,
    pub name: String,
    pub path: String,
    pub file_info: String,
}

#[derive(Debug, Clone)]
pub struct ProcessSnapshot {
    pub pid: u32,
    pub gid: u32,
    pub name: String,
    pub path: String,
    pub command_line: Option<String>,
    pub process_state: String,
    pub total_ops: u64,
    pub high_entropy_files: usize,
    pub driver_message_count: usize,
    pub ops_read: u64,
    pub ops_written: u64,
    pub ops_open: u64,
    pub ops_setinfo: u64,
    pub bytes_read: u64,
    pub bytes_written: u64,
    pub files_created: usize,
    pub files_updated: usize,
    pub files_deleted: usize,
    pub directories_touched: usize,
    pub is_malicious: bool,
    pub detections: Vec<String>,
    pub detection_details: Option<String>,
    pub named_conditions: Vec<String>,
    pub detected_apis: Vec<String>,
    pub network_targets: Vec<String>,
    pub rootkit_implicated: bool,
    pub rootkit_findings: Vec<String>,
    pub remediation_target: Option<String>,
    pub signature_summary: String,
    pub sample_created_paths: Vec<String>,
    pub sample_updated_paths: Vec<String>,
    pub restart_cleanup_requested: bool,
}

#[derive(Debug, Clone, Default)]
pub struct AVIntegrationStatus {
    pub is_enabled: bool,
    pub service_running: bool,
    pub config_exists: bool,
    pub signatures_count: usize,
}

#[derive(Debug, Clone)]
pub struct NetworkListener {
    pub protocol: String,
    pub local_addr: String,
    pub process_name: String,
    pub pid: u32,
    pub process_path: Option<String>,
}

#[derive(Debug, Clone)]
pub struct DriverEntry {
    pub name: String,
    pub display_name: String,
    pub path: String,
    pub state: String,
    pub file_info: String,
}

#[derive(Debug, Clone)]
pub struct ExtensionEntry {
    pub browser: String,
    pub profile: String,
    pub name: String,
    pub version: String,
    pub id: String,
    pub path: String,
}

#[derive(Debug, Clone)]
pub struct RootkitEntry {
    pub label: String,
    pub description: String,
    pub address: u64,
    pub pid: u32,
    pub severity: u8,
}

impl SystemReport {
    fn sort_sections(&mut self) {
        self.startups.sort_by(|a, b| {
            a.location
                .cmp(&b.location)
                .then_with(|| a.name.cmp(&b.name))
                .then_with(|| a.command.cmp(&b.command))
        });
        self.services
            .sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.path.cmp(&b.path)));
        self.scheduled_tasks.sort_by(|a, b| {
            a.task_path
                .cmp(&b.task_path)
                .then_with(|| a.command.cmp(&b.command))
        });
        self.persistence_entries.sort_by(|a, b| {
            a.category
                .cmp(&b.category)
                .then_with(|| a.location.cmp(&b.location))
                .then_with(|| a.name.cmp(&b.name))
        });
        self.hosts_entries.sort();
        self.running_processes
            .sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.pid.cmp(&b.pid)));
        self.network_listeners.sort_by(|a, b| {
            a.process_name
                .cmp(&b.process_name)
                .then_with(|| a.pid.cmp(&b.pid))
                .then_with(|| a.local_addr.cmp(&b.local_addr))
        });
        self.kernel_drivers
            .sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.path.cmp(&b.path)));
        self.browser_extensions.sort_by(|a, b| {
            a.browser
                .cmp(&b.browser)
                .then_with(|| a.profile.cmp(&b.profile))
                .then_with(|| a.name.cmp(&b.name))
                .then_with(|| a.id.cmp(&b.id))
        });
        self.monitored_processes.sort_by(|a, b| {
            b.is_malicious
                .cmp(&a.is_malicious)
                .then_with(|| b.detections.len().cmp(&a.detections.len()))
                .then_with(|| b.total_ops.cmp(&a.total_ops))
                .then_with(|| b.high_entropy_files.cmp(&a.high_entropy_files))
                .then_with(|| a.path.cmp(&b.path))
                .then_with(|| a.pid.cmp(&b.pid))
        });
        self.rootkit_findings.sort_by(|a, b| {
            b.severity
                .cmp(&a.severity)
                .then_with(|| a.label.cmp(&b.label))
                .then_with(|| a.pid.cmp(&b.pid))
        });
    }

    fn format_bytes(bytes: u64) -> String {
        const KB: f64 = 1024.0;
        const MB: f64 = KB * 1024.0;
        const GB: f64 = MB * 1024.0;

        let value = bytes as f64;
        if value >= GB {
            format!("{:.2} GB", value / GB)
        } else if value >= MB {
            format!("{:.2} MB", value / MB)
        } else if value >= KB {
            format!("{:.2} KB", value / KB)
        } else {
            format!("{} B", bytes)
        }
    }

    fn push_sample_lines(s: &mut String, label: &str, values: &[String]) {
        if values.is_empty() {
            return;
        }

        s.push_str(&format!("    {}:\n", label));
        for value in values {
            s.push_str(&format!("      - {}\n", value));
        }
    }

    pub fn collect(_config: &Config) -> Self {
        Self::collect_standalone()
    }

    pub fn collect_standalone() -> Self {
        let mut report = SystemReport::default();
        report.av_status.signatures_count = 0;
        report.timestamp = Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
        report.hostname = hostname::get()
            .map(|h| h.to_string_lossy().into_owned())
            .unwrap_or_else(|_| "Unknown".into());
        report.os_version = "Windows".to_string();

        let mut file_cache: HashMap<String, String> = HashMap::new();
        report.collect_windows_startups(&mut file_cache);
        report.collect_hosts_file();
        report.collect_network_listeners(None);
        report.collect_services_and_drivers(&mut file_cache);
        report.collect_scheduled_tasks(&mut file_cache);
        report.collect_advanced_persistence(&mut file_cache);
        report.collect_browser_extensions();
        report.collect_running_processes(&mut file_cache);

        report.sort_sections();
        report
    }

    fn expand_windows_vars(raw: &str) -> String {
        let mut s = raw.trim().to_string();
        if let Some(rest) = s.strip_prefix(r"\??\") {
            s = rest.to_string();
        }
        let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        for prefix in [r"\SystemRoot\", r"SystemRoot\", r"system32\", r"System32\"] {
            if s.len() >= prefix.len() && s[..prefix.len()].eq_ignore_ascii_case(prefix) {
                let tail = &s[prefix.len()..];
                if prefix.to_ascii_lowercase().starts_with("system32") {
                    s = format!(r"{sys_root}\System32\{tail}");
                } else {
                    s = format!(r"{sys_root}\{tail}");
                }
                break;
            }
        }
        let mut out = String::with_capacity(s.len());
        let mut rest = s.as_str();
        while let Some(start) = rest.find('%') {
            out.push_str(&rest[..start]);
            let after = &rest[start + 1..];
            if let Some(end) = after.find('%') {
                let var = &after[..end];
                if !var.is_empty() {
                    if let Ok(val) = std::env::var(var) {
                        out.push_str(&val);
                    } else {
                        out.push('%');
                        out.push_str(var);
                        out.push('%');
                    }
                    rest = &after[end + 1..];
                    continue;
                }
            }
            out.push('%');
            rest = after;
        }
        out.push_str(rest);
        out
    }

    fn extract_executable_target(raw: &str) -> Option<String> {
        let expanded = Self::expand_windows_vars(raw);
        let trimmed = expanded.trim();
        if trimmed.is_empty() {
            return None;
        }
        if let Some(quoted) = trimmed.strip_prefix('"') {
            if let Some(end) = quoted.find('"') {
                let candidate = quoted[..end].trim();
                if !candidate.is_empty() {
                    return Some(candidate.to_string());
                }
            }
        }
        let lower = trimmed.to_ascii_lowercase();
        for ext in [
            ".exe", ".dll", ".sys", ".scr", ".com", ".bat", ".cmd", ".ps1", ".vbs", ".msi",
        ] {
            if let Some(pos) = lower.find(ext) {
                let end = pos + ext.len();
                let next = trimmed.as_bytes().get(end).copied();
                if next.is_none() || matches!(next, Some(b' ' | b'\t' | b',' | b';' | b'"')) {
                    return Some(trimmed[..end].trim().to_string());
                }
            }
        }
        trimmed
            .split_whitespace()
            .next()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    }

    fn annotate_command_target(raw: &str, cache: &mut HashMap<String, String>) -> String {
        let Some(target) = Self::extract_executable_target(raw) else {
            return String::new();
        };
        let resolved = crate::pe_hashes::normalize_windows_path(&target).unwrap_or(target);
        let key = resolved.to_ascii_lowercase();
        if let Some(cached) = cache.get(&key) {
            return cached.clone();
        }
        let path_obj = Path::new(&resolved);
        let info = if !path_obj.is_file() {
            let b = resolved.as_bytes();
            let looks_like_path = resolved.starts_with(r"\\")
                || (b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':');
            if looks_like_path {
                "[File Missing]".to_string()
            } else {
                String::new()
            }
        } else {
            let signer_part = match crate::firewall::engine::query_signer_for_report(&resolved) {
                Some(sig) if sig.is_trusted => format!(
                    "Signed: {}",
                    sig.signer_name.as_deref().unwrap_or("Trusted")
                ),
                Some(sig) if sig.status == "invalid" || sig.status == "untrusted" => {
                    format!("Sig:{}", sig.status)
                }
                _ => "Unsigned".to_string(),
            };
            let hash_part = crate::pe_hashes::compute_file_hashes_cached(&resolved)
                .map(|h| {
                    let short = h.sha256.get(..16).unwrap_or(&h.sha256);
                    format!(" | SHA256:{short}")
                })
                .unwrap_or_default();
            format!("[{signer_part}{hash_part}]")
        };
        cache.insert(key, info.clone());
        info
    }

    fn collect_windows_startups(&mut self, cache: &mut HashMap<String, String>) {
        let registry_paths = [
            (
                HKEY_LOCAL_MACHINE,
                "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
                "HKLM\\Run",
            ),
            (
                HKEY_LOCAL_MACHINE,
                "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
                "HKLM\\RunOnce",
            ),
            (
                HKEY_CURRENT_USER,
                "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
                "HKCU\\Run",
            ),
            (
                HKEY_CURRENT_USER,
                "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
                "HKCU\\RunOnce",
            ),
            (
                HKEY_LOCAL_MACHINE,
                "SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run",
                "HKLM\\Run (x64)",
            ),
            (
                HKEY_LOCAL_MACHINE,
                "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer\\Run",
                "HKLM\\Policies\\Run",
            ),
            (
                HKEY_CURRENT_USER,
                "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer\\Run",
                "HKCU\\Policies\\Run",
            ),
        ];

        for (hive, path, label) in registry_paths {
            let hk = RegKey::predef(hive);
            if let Ok(key) = hk.open_subkey(path) {
                for (name, value) in key.enum_values().flatten() {
                    let command = value.to_string();
                    let file_info = Self::annotate_command_target(&command, cache);
                    self.startups.push(StartupEntry {
                        location: label.to_string(),
                        name,
                        command,
                        file_info,
                    });
                }
            }
        }

        if let Ok(appdata) = std::env::var("APPDATA") {
            let user_startup =
                Path::new(&appdata).join("Microsoft\\Windows\\Start Menu\\Programs\\Startup");
            self.collect_folder_startups(&user_startup, "User Startup Folder", cache);
        }
        if let Ok(programdata) = std::env::var("PROGRAMDATA") {
            let common_startup =
                Path::new(&programdata).join("Microsoft\\Windows\\Start Menu\\Programs\\Startup");
            self.collect_folder_startups(&common_startup, "Common Startup Folder", cache);
        }
    }

    fn collect_folder_startups(
        &mut self,
        path: &Path,
        label: &str,
        cache: &mut HashMap<String, String>,
    ) {
        if let Ok(entries) = fs::read_dir(path) {
            for entry in entries.flatten() {
                if let Ok(ft) = entry.file_type()
                    && ft.is_file()
                {
                    let command = entry.path().to_string_lossy().into_owned();
                    let file_info = Self::annotate_command_target(&command, cache);
                    self.startups.push(StartupEntry {
                        location: label.to_string(),
                        name: entry.file_name().to_string_lossy().into_owned(),
                        command,
                        file_info,
                    });
                }
            }
        }
    }

    fn collect_hosts_file(&mut self) {
        let path = "C:\\Windows\\System32\\drivers\\etc\\hosts";
        if let Ok(content) = fs::read_to_string(path) {
            for line in content.lines() {
                let trimmed = line.trim();
                if !trimmed.is_empty() && !trimmed.starts_with('#') {
                    self.hosts_entries.push(trimmed.to_string());
                }
            }
        }
    }

    fn collect_network_listeners(
        &mut self,
        firewall_pids: Option<&std::collections::HashSet<u32>>,
    ) {
        if let Some(pids) = firewall_pids {
            for &pid in pids {
                let process_path = resolve_process_path(pid)
                    .map(|path: std::path::PathBuf| path.to_string_lossy().into_owned());
                let process_name = process_path
                    .as_ref()
                    .and_then(|path| {
                        Path::new(path)
                            .file_name()
                            .map(|name| name.to_string_lossy().into_owned())
                    })
                    .unwrap_or_else(|| "Firewall-Observed Process".to_string());
                self.network_listeners.push(NetworkListener {
                    protocol: "TCP/UDP (Firewall)".to_string(),
                    local_addr: "0.0.0.0:*".to_string(),
                    process_name,
                    pid: pid,
                    process_path,
                });
            }
        }

        // Use firewall-observed PIDs for the report
    }

    fn service_start_label(start: Option<u32>) -> &'static str {
        match start {
            Some(0) => "Boot",
            Some(1) => "System",
            Some(2) => "Auto",
            Some(3) => "Manual",
            Some(4) => "Disabled",
            _ => "Unknown",
        }
    }

    fn collect_services_and_drivers(&mut self, cache: &mut HashMap<String, String>) {
        let hk = RegKey::predef(HKEY_LOCAL_MACHINE);
        if let Ok(services) = hk.open_subkey("SYSTEM\\CurrentControlSet\\Services") {
            for name in services.enum_keys().flatten() {
                if let Ok(svc) = services.open_subkey(&name) {
                    let svc_type: u32 = svc.get_value("Type").unwrap_or(0);
                    let display_name: String = svc
                        .get_value("DisplayName")
                        .unwrap_or_else(|_| name.clone());
                    let image_path: String = svc.get_value("ImagePath").unwrap_or_default();
                    let start: Option<u32> = svc.get_value("Start").ok();
                    let start_label = Self::service_start_label(start);
                    if svc_type == 1 || svc_type == 2 {
                        let file_info = Self::annotate_command_target(&image_path, cache);
                        self.kernel_drivers.push(DriverEntry {
                            name: name.clone(),
                            display_name,
                            path: image_path,
                            state: format!("{start_label} (Type {svc_type})"),
                            file_info,
                        });
                    } else if (svc_type & 0x10) != 0 || (svc_type & 0x20) != 0 {
                        let target = if image_path.is_empty() {
                            svc.open_subkey("Parameters")
                                .ok()
                                .and_then(|p| p.get_value::<String, _>("ServiceDll").ok())
                                .unwrap_or_default()
                        } else {
                            image_path
                        };
                        if target.is_empty() {
                            continue;
                        }
                        let file_info = Self::annotate_command_target(&target, cache);
                        self.services.push(ServiceEntry {
                            name: name.clone(),
                            display_name,
                            path: target,
                            start_type: start_label.to_string(),
                            file_info,
                        });
                    }
                }
            }
        }
    }

    fn decode_task_xml(bytes: &[u8]) -> String {
        if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
            let units: Vec<u16> = rest
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            String::from_utf16_lossy(&units)
        } else if let Some(rest) = bytes.strip_prefix(&[0xFE, 0xFF]) {
            let units: Vec<u16> = rest
                .chunks_exact(2)
                .map(|c| u16::from_be_bytes([c[0], c[1]]))
                .collect();
            String::from_utf16_lossy(&units)
        } else {
            String::from_utf8_lossy(bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes))
                .into_owned()
        }
    }

    fn extract_xml_tag(xml: &str, tag: &str) -> Option<String> {
        let open = format!("<{tag}>");
        let close = format!("</{tag}>");
        let start = xml.find(&open)? + open.len();
        let end = xml[start..].find(&close)? + start;
        let val = xml[start..end].trim();
        (!val.is_empty()).then(|| val.to_string())
    }

    fn collect_scheduled_tasks(&mut self, cache: &mut HashMap<String, String>) {
        const MAX_TASK_FILES: usize = 2000;
        const MAX_TASK_BYTES: u64 = 256 * 1024;
        let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        let tasks_root = Path::new(&sys_root).join("System32\\Tasks");
        if !tasks_root.is_dir() {
            return;
        }
        let mut stack = vec![tasks_root.clone()];
        let mut seen = 0usize;
        while let Some(dir) = stack.pop() {
            if seen >= MAX_TASK_FILES {
                break;
            }
            let Ok(rd) = fs::read_dir(&dir) else {
                continue;
            };
            for entry in rd.flatten() {
                if seen >= MAX_TASK_FILES {
                    break;
                }
                let path = entry.path();
                if path.is_dir() {
                    stack.push(path);
                    continue;
                }
                seen += 1;
                let Ok(meta) = entry.metadata() else {
                    continue;
                };
                if meta.len() > MAX_TASK_BYTES {
                    continue;
                }
                let Ok(bytes) = fs::read(&path) else {
                    continue;
                };
                let xml = Self::decode_task_xml(&bytes);
                let Some(command) = Self::extract_xml_tag(&xml, "Command") else {
                    continue;
                };
                let arguments = Self::extract_xml_tag(&xml, "Arguments").unwrap_or_default();
                let enabled = Self::extract_xml_tag(&xml, "Enabled")
                    .map(|v| !v.eq_ignore_ascii_case("false"))
                    .unwrap_or(true);
                let rel = path
                    .strip_prefix(&tasks_root)
                    .map(|p| format!("\\{}", p.to_string_lossy()))
                    .unwrap_or_else(|_| path.to_string_lossy().into_owned());
                let file_info = Self::annotate_command_target(&command, cache);
                self.scheduled_tasks.push(ScheduledTaskEntry {
                    task_path: rel,
                    command,
                    arguments,
                    enabled,
                    file_info,
                });
            }
        }
    }

    fn read_reg_string_or_multi(key: &RegKey, name: &str) -> Option<String> {
        if let Ok(multi) = key.get_value::<Vec<String>, _>(name) {
            let joined: Vec<String> = multi
                .into_iter()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            return (!joined.is_empty()).then(|| joined.join("; "));
        }
        key.get_value::<String, _>(name)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    }

    fn collect_advanced_persistence(&mut self, cache: &mut HashMap<String, String>) {
        let hk = RegKey::predef(HKEY_LOCAL_MACHINE);
        let value_checks: &[(&str, &str, &str, &[&str])] = &[
            (
                "Winlogon",
                "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon",
                r"HKLM\...\Winlogon",
                &["Shell", "Userinit", "Notify", "Taskman"],
            ),
            (
                "AppInit",
                "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Windows",
                r"HKLM\...\Windows",
                &["AppInit_DLLs", "LoadAppInit_DLLs"],
            ),
            (
                "AppInit (WOW64)",
                "SOFTWARE\\WOW6432Node\\Microsoft\\Windows NT\\CurrentVersion\\Windows",
                r"HKLM\WOW64\...\Windows",
                &["AppInit_DLLs", "LoadAppInit_DLLs"],
            ),
            (
                "LSA Packages",
                "SYSTEM\\CurrentControlSet\\Control\\Lsa",
                r"HKLM\...\Control\Lsa",
                &[
                    "Security Packages",
                    "Authentication Packages",
                    "Notification Packages",
                ],
            ),
        ];

        for (cat, subkey, loc, names) in value_checks {
            if let Ok(key) = hk.open_subkey(subkey) {
                for &val_name in *names {
                    if let Some(val) = Self::read_reg_string_or_multi(&key, val_name) {
                        let file_info = if val_name == "LoadAppInit_DLLs" {
                            String::new()
                        } else {
                            Self::annotate_command_target(&val, cache)
                        };
                        self.persistence_entries.push(PersistenceEntry {
                            category: (*cat).to_string(),
                            location: (*loc).to_string(),
                            name: val_name.to_string(),
                            value: val,
                            file_info,
                        });
                    }
                }
            }
        }

        if let Ok(ifeo) = hk.open_subkey(
            "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options",
        ) {
            for app in ifeo.enum_keys().flatten() {
                if let Ok(sub) = ifeo.open_subkey(&app) {
                    if let Some(dbg) = Self::read_reg_string_or_multi(&sub, "Debugger") {
                        let file_info = Self::annotate_command_target(&dbg, cache);
                        self.persistence_entries.push(PersistenceEntry {
                            category: "IFEO".to_string(),
                            location: format!(r"HKLM\...\IFEO\{app}"),
                            name: "Debugger".to_string(),
                            value: dbg,
                            file_info,
                        });
                    }
                    if let Ok(gf) = sub.get_value::<u32, _>("GlobalFlag")
                        && gf != 0
                    {
                        self.persistence_entries.push(PersistenceEntry {
                            category: "IFEO".to_string(),
                            location: format!(r"HKLM\...\IFEO\{app}"),
                            name: "GlobalFlag".to_string(),
                            value: format!("0x{gf:X}"),
                            file_info: String::new(),
                        });
                    }
                }
            }
        }

        if let Ok(spe) =
            hk.open_subkey("SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\SilentProcessExit")
        {
            for app in spe.enum_keys().flatten() {
                if let Ok(sub) = spe.open_subkey(&app)
                    && let Some(mon) = Self::read_reg_string_or_multi(&sub, "MonitorProcess")
                {
                    let file_info = Self::annotate_command_target(&mon, cache);
                    self.persistence_entries.push(PersistenceEntry {
                        category: "SilentProcessExit".to_string(),
                        location: format!(r"HKLM\...\SilentProcessExit\{app}"),
                        name: "MonitorProcess".to_string(),
                        value: mon,
                        file_info,
                    });
                }
            }
        }

        self.collect_wmi_subscriptions(cache);
    }

    fn collect_wmi_subscriptions(&mut self, cache: &mut HashMap<String, String>) {
        use std::mem::ManuallyDrop;
        use windows::Win32::Foundation::{RPC_E_CHANGED_MODE, RPC_E_TOO_LATE};
        use windows::Win32::Security::PSECURITY_DESCRIPTOR;
        use windows::Win32::System::Com::{
            CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx,
            CoInitializeSecurity, CoSetProxyBlanket, CoUninitialize, EOAC_NONE,
            RPC_C_AUTHN_LEVEL_CALL, RPC_C_AUTHN_LEVEL_DEFAULT, RPC_C_IMP_LEVEL_IMPERSONATE,
            VARIANT, VT_BSTR,
        };
        use windows::Win32::System::Ole::VariantClear;
        use windows::Win32::System::Rpc::{RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE};
        use windows::Win32::System::Wmi::{
            IWbemClassObject, IWbemLocator, WBEM_FLAG_FORWARD_ONLY, WBEM_FLAG_RETURN_IMMEDIATELY,
            WBEM_INFINITE, WbemLocator,
        };
        use windows::core::{BSTR, PCWSTR, w};

        struct ComGuard(bool);
        impl Drop for ComGuard {
            fn drop(&mut self) {
                if self.0 {
                    unsafe { CoUninitialize() };
                }
            }
        }

        fn wmi_bstr(obj: &IWbemClassObject, prop: PCWSTR) -> Option<String> {
            let mut variant = VARIANT::default();
            if unsafe { obj.Get(prop, 0, &mut variant, None, None) }.is_err() {
                return None;
            }
            let vt = unsafe { variant.Anonymous.Anonymous.vt };
            let out = if vt == VT_BSTR {
                let bstr = unsafe {
                    ManuallyDrop::into_inner(variant.Anonymous.Anonymous.Anonymous.bstrVal.clone())
                };
                let s = bstr.to_string();
                (!s.trim().is_empty()).then_some(s)
            } else {
                None
            };
            let _ = unsafe { VariantClear(&mut variant) };
            out
        }

        let com = match unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) } {
            Ok(_) => ComGuard(true),
            Err(e) if e.code() == RPC_E_CHANGED_MODE => ComGuard(false),
            Err(_) => return,
        };
        let _ = &com;
        match unsafe {
            CoInitializeSecurity(
                PSECURITY_DESCRIPTOR::default(),
                -1,
                None,
                None,
                RPC_C_AUTHN_LEVEL_DEFAULT,
                RPC_C_IMP_LEVEL_IMPERSONATE,
                None,
                EOAC_NONE,
                None,
            )
        } {
            Ok(_) => {}
            Err(e) if e.code() == RPC_E_TOO_LATE => {}
            Err(_) => return,
        }
        let Ok(locator): Result<IWbemLocator, _> =
            (unsafe { CoCreateInstance(&WbemLocator, None, CLSCTX_INPROC_SERVER) })
        else {
            return;
        };
        let ns = BSTR::from(r"ROOT\subscription");
        let empty = BSTR::new();
        let Ok(services) =
            (unsafe { locator.ConnectServer(&ns, &empty, &empty, &empty, 0, &empty, None) })
        else {
            return;
        };
        if unsafe {
            CoSetProxyBlanket(
                &services,
                RPC_C_AUTHN_WINNT,
                RPC_C_AUTHZ_NONE,
                None,
                RPC_C_AUTHN_LEVEL_CALL,
                RPC_C_IMP_LEVEL_IMPERSONATE,
                None,
                EOAC_NONE,
            )
        }
        .is_err()
        {
            return;
        }

        let lang = BSTR::from("WQL");
        let queries: &[(&str, &str)] = &[
            ("WMI EventFilter", "SELECT Name, Query FROM __EventFilter"),
            (
                "WMI CommandLineConsumer",
                "SELECT Name, ExecutablePath, CommandLineTemplate FROM CommandLineEventConsumer",
            ),
            (
                "WMI ActiveScriptConsumer",
                "SELECT Name, ScriptFileName, ScriptText FROM ActiveScriptEventConsumer",
            ),
        ];

        for &(cat, wql) in queries {
            let query = BSTR::from(wql);
            let Ok(enumerator) = (unsafe {
                services.ExecQuery(
                    &lang,
                    &query,
                    WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY,
                    None,
                )
            }) else {
                continue;
            };
            loop {
                let mut returned = 0u32;
                let mut objs = [None];
                if unsafe { enumerator.Next(WBEM_INFINITE, &mut objs, &mut returned) }
                    .ok()
                    .is_err()
                    || returned == 0
                {
                    break;
                }
                let Some(obj) = objs[0].as_ref() else {
                    continue;
                };
                let name = wmi_bstr(obj, w!("Name")).unwrap_or_else(|| "Unnamed".into());
                let (val, target_hint) = match cat {
                    "WMI EventFilter" => (wmi_bstr(obj, w!("Query")).unwrap_or_default(), None),
                    "WMI CommandLineConsumer" => {
                        let exe = wmi_bstr(obj, w!("ExecutablePath")).unwrap_or_default();
                        let cmd = wmi_bstr(obj, w!("CommandLineTemplate")).unwrap_or_default();
                        let hint = (!exe.is_empty())
                            .then_some(exe.clone())
                            .or_else(|| (!cmd.is_empty()).then_some(cmd.clone()));
                        let val = match (exe.is_empty(), cmd.is_empty()) {
                            (false, false) => format!("{exe} | {cmd}"),
                            (false, true) => exe,
                            (true, false) => cmd,
                            (true, true) => String::new(),
                        };
                        (val, hint)
                    }
                    _ => {
                        let sf = wmi_bstr(obj, w!("ScriptFileName")).unwrap_or_default();
                        let st = wmi_bstr(obj, w!("ScriptText")).unwrap_or_default();
                        let hint = (!sf.is_empty()).then_some(sf.clone());
                        let val = if !sf.is_empty() {
                            sf
                        } else {
                            st.chars().take(180).collect()
                        };
                        (val, hint)
                    }
                };
                let file_info = target_hint
                    .as_deref()
                    .map(|h| Self::annotate_command_target(h, cache))
                    .unwrap_or_default();
                self.persistence_entries.push(PersistenceEntry {
                    category: cat.to_string(),
                    location: r"ROOT\subscription".to_string(),
                    name,
                    value: val,
                    file_info,
                });
            }
        }
    }

    fn resolve_i18n_extension_name(ver_dir: &Path, raw_name: &str) -> String {
        let Some(inner) = raw_name
            .strip_prefix("__MSG_")
            .and_then(|s| s.strip_suffix("__"))
        else {
            return raw_name.to_string();
        };
        for loc in ["en", "en_US", "en-US"] {
            let msg_path = ver_dir.join("_locales").join(loc).join("messages.json");
            let Ok(text) = fs::read_to_string(&msg_path) else {
                continue;
            };
            let Ok(serde_json::Value::Object(map)) =
                serde_json::from_str::<serde_json::Value>(&text)
            else {
                continue;
            };
            for (k, v) in map {
                if k.eq_ignore_ascii_case(inner)
                    && let Some(msg) = v.get("message").and_then(|m| m.as_str())
                    && !msg.trim().is_empty()
                {
                    return msg.trim().to_string();
                }
            }
        }
        raw_name.to_string()
    }

    fn read_extension_manifest(ext_dir: &Path) -> (String, String) {
        let mut versions: Vec<(String, PathBuf)> = fs::read_dir(ext_dir)
            .ok()
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|e| {
                let p = e.path();
                p.is_dir()
                    .then(|| (e.file_name().to_string_lossy().into_owned(), p))
            })
            .collect();
        versions.sort_by(|a, b| a.0.cmp(&b.0));
        let Some((ver_name, ver_dir)) = versions.pop() else {
            return ("Unknown Extension".to_string(), String::new());
        };
        let manifest_path = ver_dir.join("manifest.json");
        let Ok(text) = fs::read_to_string(&manifest_path) else {
            return ("Unknown Extension".to_string(), ver_name);
        };
        let Ok(val) = serde_json::from_str::<serde_json::Value>(&text) else {
            return ("Unknown Extension".to_string(), ver_name);
        };
        let version = val
            .get("version")
            .and_then(|v| v.as_str())
            .map(str::to_string)
            .unwrap_or(ver_name);
        let raw_name = val
            .get("name")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("Unknown Extension");
        let name = Self::resolve_i18n_extension_name(&ver_dir, raw_name);
        (name, version)
    }

    fn collect_browser_extensions(&mut self) {
        let mut user_data_roots: Vec<(&str, PathBuf)> = Vec::new();
        if let Ok(local_appdata) = std::env::var("LOCALAPPDATA") {
            let base = Path::new(&local_appdata);
            user_data_roots.push(("Google Chrome", base.join(r"Google\Chrome\User Data")));
            user_data_roots.push(("Microsoft Edge", base.join(r"Microsoft\Edge\User Data")));
            user_data_roots.push(("Brave", base.join(r"BraveSoftware\Brave-Browser\User Data")));
            user_data_roots.push(("Vivaldi", base.join(r"Vivaldi\User Data")));
        }
        if let Ok(appdata) = std::env::var("APPDATA") {
            let base = Path::new(&appdata);
            user_data_roots.push(("Opera", base.join(r"Opera Software\Opera Stable")));
        }

        for (browser, root) in user_data_roots {
            if !root.is_dir() {
                continue;
            }
            if root.join("Extensions").is_dir() {
                self.scan_extension_dir(&root.join("Extensions"), browser, "Default");
                continue;
            }
            if let Ok(entries) = fs::read_dir(&root) {
                for entry in entries.flatten() {
                    let path = entry.path();
                    if !path.is_dir() {
                        continue;
                    }
                    let prof = entry.file_name().to_string_lossy().into_owned();
                    if prof == "Default" || prof.starts_with("Profile ") {
                        let ext_dir = path.join("Extensions");
                        if ext_dir.is_dir() {
                            self.scan_extension_dir(&ext_dir, browser, &prof);
                        }
                    }
                }
            }
        }
    }

    fn scan_extension_dir(&mut self, path: &Path, browser: &str, profile: &str) {
        if let Ok(entries) = fs::read_dir(path) {
            for entry in entries.flatten() {
                let ext_path = entry.path();
                if !ext_path.is_dir() {
                    continue;
                }
                let id = entry.file_name().to_string_lossy().into_owned();
                let (name, version) = Self::read_extension_manifest(&ext_path);
                self.browser_extensions.push(ExtensionEntry {
                    browser: browser.to_string(),
                    profile: profile.to_string(),
                    name,
                    version,
                    id,
                    path: ext_path.to_string_lossy().into_owned(),
                });
            }
        }
    }

    fn collect_running_processes(&mut self, cache: &mut HashMap<String, String>) {
        use windows::Win32::Foundation::{CloseHandle, MAX_PATH};
        use windows::Win32::System::Diagnostics::ToolHelp::{
            CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
            TH32CS_SNAPPROCESS,
        };
        use windows::Win32::System::Threading::{
            OpenProcess, PROCESS_NAME_FORMAT, PROCESS_QUERY_LIMITED_INFORMATION,
            QueryFullProcessImageNameW,
        };
        use windows::core::PWSTR;

        const MAX_REPORT_PROCS: usize = 500;
        let Ok(snap) = (unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }) else {
            return;
        };
        let mut entry = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        if unsafe { Process32FirstW(snap, &mut entry) }.as_bool() {
            loop {
                if self.running_processes.len() >= MAX_REPORT_PROCS {
                    break;
                }
                let pid = entry.th32ProcessID;
                if pid != 0 && pid != 4 {
                    let name_len = entry
                        .szExeFile
                        .iter()
                        .position(|&c| c == 0)
                        .unwrap_or(entry.szExeFile.len());
                    let name = String::from_utf16_lossy(&entry.szExeFile[..name_len]);
                    let mut path = String::new();
                    if let Ok(h_proc) =
                        unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }
                    {
                        let mut buf = [0u16; MAX_PATH as usize * 2];
                        let mut len = buf.len() as u32;
                        if unsafe {
                            QueryFullProcessImageNameW(
                                h_proc,
                                PROCESS_NAME_FORMAT(0),
                                PWSTR(buf.as_mut_ptr()),
                                &mut len,
                            )
                        }
                        .as_bool()
                            && len > 0
                        {
                            path = String::from_utf16_lossy(&buf[..len as usize]);
                        }
                        unsafe {
                            let _ = CloseHandle(h_proc);
                        }
                    }
                    let file_info = if path.is_empty() {
                        String::new()
                    } else {
                        Self::annotate_command_target(&path, cache)
                    };
                    self.running_processes.push(RunningProcessEntry {
                        pid,
                        ppid: entry.th32ParentProcessID,
                        name,
                        path,
                        file_info,
                    });
                }
                if !unsafe { Process32NextW(snap, &mut entry) }.as_bool() {
                    break;
                }
            }
        }
        unsafe {
            let _ = CloseHandle(snap);
        }
    }

    pub fn to_hijackthis_string(&self) -> String {
        let mut s = String::new();
        let malicious_processes = self
            .monitored_processes
            .iter()
            .filter(|p| p.is_malicious)
            .count();
        let processes_with_detections = self
            .monitored_processes
            .iter()
            .filter(|p| !p.detections.is_empty())
            .count();
        let active_processes = self
            .monitored_processes
            .iter()
            .filter(|p| p.total_ops > 0 || p.high_entropy_files > 0)
            .count();

        s.push_str(&format!(
            "HydraDragon Owlyshield Advanced System Report - {}\n",
            self.timestamp
        ));
        s.push_str("------------------------------------------------------------------\n");
        s.push_str(&format!("Hostname: {}\n", self.hostname));
        s.push_str(&format!("OS: {}\n\n", self.os_version));

        s.push_str("-- Summary --\n");
        s.push_str(&format!(
            "Tracked Processes: {} (Malicious: {}, With Detections: {}, Active: {})\n",
            self.monitored_processes.len(),
            malicious_processes,
            processes_with_detections,
            active_processes
        ));
        s.push_str(&format!("Startup Entries: {}\n", self.startups.len()));
        s.push_str(&format!("Services: {}\n", self.services.len()));
        s.push_str(&format!(
            "Scheduled Tasks: {}\n",
            self.scheduled_tasks.len()
        ));
        s.push_str(&format!(
            "Advanced Persistence Entries: {}\n",
            self.persistence_entries.len()
        ));
        s.push_str(&format!("Hosts Entries: {}\n", self.hosts_entries.len()));
        s.push_str(&format!(
            "Running Processes: {}\n",
            self.running_processes.len()
        ));
        s.push_str(&format!(
            "Firewall Listener PIDs: {}\n",
            self.network_listeners.len()
        ));
        s.push_str(&format!("Kernel Drivers: {}\n", self.kernel_drivers.len()));
        s.push_str(&format!(
            "Browser Extensions: {}\n",
            self.browser_extensions.len()
        ));
        s.push_str(&format!(
            "Rootkit Findings: {}\n\n",
            self.rootkit_findings.len()
        ));

        s.push_str("-- HydraDragon Integration (O24) --\n");
        s.push_str(&format!("O24 - Firewall Status: Enabled\n"));
        s.push_str(&format!(
            "O24 - AV Integration: {}\n",
            if self.av_status.is_enabled {
                "ACTIVE"
            } else {
                "NOT_ENABLED"
            }
        ));
        s.push_str(&format!(
            "O24 - AV Service Running: {}\n",
            self.av_status.service_running
        ));
        s.push_str(&format!(
            "O24 - AV Config Found: {}\n",
            self.av_status.config_exists
        ));
        s.push_str(&format!(
            "O24 - AV Signatures Loaded: {}\n\n",
            self.av_status.signatures_count
        ));

        s.push_str(&format!(
            "-- Hosts File (O1, {} entries) --\n",
            self.hosts_entries.len()
        ));
        if self.hosts_entries.is_empty() {
            s.push_str("O1 - No non-comment hosts entries found.\n");
        } else {
            for entry in &self.hosts_entries {
                s.push_str(&format!("O1 - {}\n", entry));
            }
        }
        s.push_str("\n");

        s.push_str(&format!(
            "-- Registry/Startup (O4, {} entries) --\n",
            self.startups.len()
        ));
        if self.startups.is_empty() {
            s.push_str("O4 - No startup entries found.\n");
        } else {
            for entry in &self.startups {
                let info = if entry.file_info.is_empty() {
                    String::new()
                } else {
                    format!(" {}", entry.file_info)
                };
                s.push_str(&format!(
                    "O4 - {}: [{}] {}{}\n",
                    entry.location, entry.name, entry.command, info
                ));
            }
        }
        s.push_str("\n");

        s.push_str(&format!(
            "-- Advanced Persistence / Winlogon / IFEO / AppInit / LSA / WMI (O20, {} entries) --\n",
            self.persistence_entries.len()
        ));
        if self.persistence_entries.is_empty() {
            s.push_str("O20 - No advanced persistence entries found.\n");
        } else {
            for entry in &self.persistence_entries {
                let info = if entry.file_info.is_empty() {
                    String::new()
                } else {
                    format!(" {}", entry.file_info)
                };
                s.push_str(&format!(
                    "O20 - [{}] {}: {} = {}{}\n",
                    entry.category, entry.location, entry.name, entry.value, info
                ));
            }
        }
        s.push_str("\n");

        s.push_str(&format!(
            "-- Services (O23, {} entries) --\n",
            self.services.len()
        ));
        if self.services.is_empty() {
            s.push_str("O23 - No user-mode services found.\n");
        } else {
            for svc in &self.services {
                let info = if svc.file_info.is_empty() {
                    String::new()
                } else {
                    format!(" {}", svc.file_info)
                };
                s.push_str(&format!(
                    "O23 - Svc: {} ({}) [{}] - {}{}\n",
                    svc.name, svc.display_name, svc.start_type, svc.path, info
                ));
            }
        }
        s.push_str("\n");

        s.push_str(&format!(
            "-- Scheduled Tasks (O26, {} entries) --\n",
            self.scheduled_tasks.len()
        ));
        if self.scheduled_tasks.is_empty() {
            s.push_str("O26 - No scheduled tasks found.\n");
        } else {
            for t in &self.scheduled_tasks {
                let state = if t.enabled { "Enabled" } else { "Disabled" };
                let cmd = if t.arguments.is_empty() {
                    t.command.clone()
                } else {
                    format!("{} {}", t.command, t.arguments)
                };
                let info = if t.file_info.is_empty() {
                    String::new()
                } else {
                    format!(" {}", t.file_info)
                };
                s.push_str(&format!(
                    "O26 - Task [{}]: {} -> {}{}\n",
                    state, t.task_path, cmd, info
                ));
            }
        }
        s.push_str("\n");

        s.push_str(&format!(
            "-- Network Listeners (O17, {} entries) --\n",
            self.network_listeners.len()
        ));
        if self.network_listeners.is_empty() {
            s.push_str("O17 - No firewall-observed listeners found.\n");
        } else {
            for l in &self.network_listeners {
                if let Some(path) = &l.process_path {
                    s.push_str(&format!(
                        "O17 - {} - {} (PID: {}) [{}] ({})\n",
                        l.protocol, l.local_addr, l.pid, l.process_name, path
                    ));
                } else {
                    s.push_str(&format!(
                        "O17 - {} - {} (PID: {}) [{}]\n",
                        l.protocol, l.local_addr, l.pid, l.process_name
                    ));
                }
            }
        }
        s.push_str("\n");

        s.push_str(&format!(
            "-- Kernel Drivers (O18, {} entries) --\n",
            self.kernel_drivers.len()
        ));
        if self.kernel_drivers.is_empty() {
            s.push_str("O18 - No kernel drivers found.\n");
        } else {
            for d in &self.kernel_drivers {
                let info = if d.file_info.is_empty() {
                    String::new()
                } else {
                    format!(" {}", d.file_info)
                };
                s.push_str(&format!(
                    "O18 - {}: {} [{}] ({}){}\n",
                    d.name, d.display_name, d.path, d.state, info
                ));
            }
        }
        s.push_str("\n");

        s.push_str(&format!(
            "-- Browser Extensions (O23-Ext, {} entries) --\n",
            self.browser_extensions.len()
        ));
        if self.browser_extensions.is_empty() {
            s.push_str("O23-Ext - No browser extensions found.\n");
        } else {
            for e in &self.browser_extensions {
                let ver = if e.version.is_empty() {
                    String::new()
                } else {
                    format!(" v{}", e.version)
                };
                s.push_str(&format!(
                    "O23-Ext - {} [{}]: {}{} [ID: {}] ({})\n",
                    e.browser, e.profile, e.name, ver, e.id, e.path
                ));
            }
        }
        s.push_str("\n");

        s.push_str(&format!(
            "-- Running Processes (P-Live, {} entries) --\n",
            self.running_processes.len()
        ));
        if self.running_processes.is_empty() {
            s.push_str("P-Live - No running processes captured.\n");
        } else {
            for p in &self.running_processes {
                let path = if p.path.is_empty() {
                    "<path unavailable>"
                } else {
                    p.path.as_str()
                };
                let info = if p.file_info.is_empty() {
                    String::new()
                } else {
                    format!(" {}", p.file_info)
                };
                s.push_str(&format!(
                    "P-Live - PID {} (PPID {}) {}: {}{}\n",
                    p.pid, p.ppid, p.name, path, info
                ));
            }
        }
        s.push_str("\n");

        s.push_str(&format!(
            "-- Monitored Processes behavioral snapshot ({} tracked, {} malicious, {} with detections, {} active) --\n",
            self.monitored_processes.len(),
            malicious_processes,
            processes_with_detections,
            active_processes,
        ));
        if self.monitored_processes.is_empty() {
            s.push_str("P - No tracked processes in snapshot.\n");
        }
        for m in &self.monitored_processes {
            let status = if m.is_malicious {
                "!!! MALICIOUS !!!"
            } else {
                "Clean"
            };
            s.push_str(&format!(
                "P {} - G {} - {} [{}]\n",
                m.pid, m.gid, m.name, status
            ));
            s.push_str(&format!("    Path: {}\n", m.path));
            s.push_str(&format!(
                "    State: {} | Signature: {}\n",
                m.process_state, m.signature_summary
            ));
            s.push_str(&format!(
                "    Activity: total_ops={} driver_msgs={} high_entropy={}\n",
                m.total_ops, m.driver_message_count, m.high_entropy_files
            ));
            s.push_str(&format!(
                "    IRP Counters: read={} write={} open={} setinfo={}\n",
                m.ops_read, m.ops_written, m.ops_open, m.ops_setinfo
            ));
            s.push_str(&format!(
                "    Bytes: read={} written={}\n",
                Self::format_bytes(m.bytes_read),
                Self::format_bytes(m.bytes_written)
            ));
            s.push_str(&format!(
                "    Files: created={} updated={} deleted={} dirs_touched={}\n",
                m.files_created, m.files_updated, m.files_deleted, m.directories_touched
            ));
            if let Some(cmdline) = &m.command_line
                && !cmdline.trim().is_empty()
            {
                s.push_str(&format!("    Command Line: {}\n", cmdline));
            }
            if let Some(remediation_target) = &m.remediation_target {
                s.push_str(&format!("    Remediation Target: {}\n", remediation_target));
            }
            if m.restart_cleanup_requested {
                s.push_str("    Restart Cleanup: QUEUED\n");
            }
            if !m.network_targets.is_empty() {
                s.push_str(&format!(
                    "    Network Targets: {}\n",
                    m.network_targets.join(", ")
                ));
            }
            if !m.detected_apis.is_empty() {
                s.push_str(&format!(
                    "    Detected APIs: {}\n",
                    m.detected_apis.join(", ")
                ));
            }
            if !m.named_conditions.is_empty() {
                s.push_str(&format!(
                    "    Named Conditions: {}\n",
                    m.named_conditions.join(", ")
                ));
            }
            for det in &m.detections {
                s.push_str(&format!("    - [DETECTION]: {}\n", det));
            }
            if let Some(details) = &m.detection_details
                && !details.trim().is_empty()
            {
                s.push_str(&format!("    Detection Details: {}\n", details));
            }
            if m.rootkit_implicated {
                s.push_str("    Rootkit Implicated: YES\n");
            }
            if !m.rootkit_findings.is_empty() {
                for finding in &m.rootkit_findings {
                    s.push_str(&format!("    - [ROOTKIT]: {}\n", finding));
                }
            }
            Self::push_sample_lines(&mut s, "Sample Created Paths", &m.sample_created_paths);
            Self::push_sample_lines(&mut s, "Sample Updated Paths", &m.sample_updated_paths);
            s.push('\n');
        }
        s.push_str("\n");

        s.push_str(&format!(
            "-- Rootkit Detection Findings (O25, {} entries) --\n",
            self.rootkit_findings.len()
        ));
        if self.rootkit_findings.is_empty() {
            s.push_str("O25 - No rootkit activity detected.\n");
        } else {
            for f in &self.rootkit_findings {
                let sev_str = match f.severity {
                    3 => "CRITICAL",
                    2 => "HIGH",
                    1 => "MEDIUM",
                    _ => "LOW",
                };
                s.push_str(&format!(
                    "O25 - [{}] {}: {} (Addr: 0x{:X}, PID: {})\n",
                    sev_str, f.label, f.description, f.address, f.pid
                ));
            }
        }

        s
    }

    pub fn save_to_file(&self) -> Result<PathBuf, std::io::Error> {
        let report_dir = globals::report_dir_or_default();
        fs::create_dir_all(&report_dir)?;

        let filename = format!(
            "HydraDragon_Analysis_Report_{}.log",
            Local::now().format("%Y%m%d_%H%M%S")
        );
        let path = report_dir.join(filename);

        fs::write(&path, self.to_hijackthis_string())?;
        Ok(path)
    }
}
