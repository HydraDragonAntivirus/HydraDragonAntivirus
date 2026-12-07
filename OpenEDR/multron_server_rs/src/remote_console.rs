//! Zero-Trust Remote Management Console backend (`viruskov.com/console/`).
//!
//! Authentication and remote command authorization use ECDSA P-256 (WebCrypto in browser,
//! Windows CNG `bcrypt.dll` on both server and OpenEDR endpoint). The server stores ONLY
//! workspace Public Keys (`VKPUB-...`) and SHA-256 hashes of per-device `agent_token`s; it
//! never sees or stores any user's Private Key (`VKPRIV-...`).

use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock, RwLock};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const STORE_FILE: &str = "console_workspaces.json";
const MAX_CLOCK_SKEW_SECS: i64 = 300;
const NONCE_TTL_SECS: i64 = 600;
const MAX_NONCE_CACHE: usize = 8192;
const ONLINE_WINDOW_SECS: i64 = 45;
const MAX_PENDING_COMMANDS: usize = 32;
const MAX_COMMAND_HISTORY: usize = 50;
const ALLOWED_ACTIONS: &[&str] = &[
    "pause_protection",
    "resume_protection",
    "kill_process",
    "quarantine_restore",
    "quarantine_delete",
    "scan_path",
];

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct QuarantineEntry {
    pub file_name: String,
    #[serde(default)]
    pub original_path: String,
    #[serde(default)]
    pub detection: String,
    #[serde(default)]
    pub sha256: String,
    #[serde(default)]
    pub timestamp: u64,
    #[serde(default)]
    pub original_size: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SignedRemoteCommand {
    pub command_id: String,
    pub action: String,
    pub params_json: String,
    pub issued_at: i64,
    pub nonce: String,
    pub signature: String,
    /// "queued" | "dispatched" | "done" | "failed"
    pub status: String,
    pub created_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dispatched_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ok: Option<bool>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub output: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct PairedDevice {
    pub machine_id: String,
    pub agent_token_hash: String,
    #[serde(default)]
    pub hostname: String,
    #[serde(default)]
    pub os_version: String,
    #[serde(default)]
    pub agent_version: String,
    #[serde(default)]
    pub protection_paused: bool,
    #[serde(default)]
    pub memory_mb: f64,
    pub first_seen: i64,
    pub last_seen: i64,
    #[serde(default)]
    pub quarantine_items: Vec<QuarantineEntry>,
    #[serde(default)]
    pub commands: VecDeque<SignedRemoteCommand>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ConsoleWorkspace {
    pub workspace_id: String,
    pub public_key: String,
    pub created_at: i64,
    #[serde(default)]
    pub devices: HashMap<String, PairedDevice>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct StoreData {
    workspaces: HashMap<String, ConsoleWorkspace>,
}

#[derive(Debug, Deserialize)]
pub struct EnqueueCommandReq {
    pub command_id: String,
    pub action: String,
    pub params_json: String,
    pub issued_at: i64,
    pub nonce: String,
    pub signature: String,
}

#[derive(Debug, Deserialize)]
pub struct AgentHeartbeatReq {
    pub public_key: String,
    pub machine_id: String,
    pub agent_token: String,
    #[serde(default)]
    pub hostname: String,
    #[serde(default)]
    pub os_version: String,
    #[serde(default)]
    pub agent_version: String,
    #[serde(default)]
    pub protection_paused: bool,
    #[serde(default)]
    pub memory_mb: f64,
    #[serde(default)]
    pub quarantine_items: Vec<QuarantineEntry>,
}

#[derive(Debug, Deserialize)]
pub struct AgentCommandResultReq {
    pub public_key: String,
    pub machine_id: String,
    pub agent_token: String,
    pub command_id: String,
    pub ok: bool,
    #[serde(default)]
    pub output: String,
}

fn store_path() -> PathBuf {
    crate::config::app_dir().join(STORE_FILE)
}

fn store() -> &'static RwLock<StoreData> {
    static STORE: OnceLock<RwLock<StoreData>> = OnceLock::new();
    STORE.get_or_init(|| {
        let data = std::fs::read_to_string(store_path())
            .ok()
            .and_then(|s| serde_json::from_str::<StoreData>(&s).ok())
            .unwrap_or_default();
        RwLock::new(data)
    })
}

fn save_store(data: &StoreData) {
    if cfg!(test) || crate::config::is_archive() {
        return;
    }
    let path = store_path();
    let tmp = path.with_extension("json.tmp");
    if let Ok(json) = serde_json::to_string_pretty(data) {
        if std::fs::write(&tmp, json).is_ok() {
            let _ = std::fs::rename(&tmp, &path);
        }
    }
}

fn sha256_bytes(input: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(input);
    h.finalize().into()
}

pub fn sha256_hex(input: &[u8]) -> String {
    hex::encode(sha256_bytes(input))
}

fn ct_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn parse_vkpub(raw_key: &str) -> Result<([u8; 65], String), String> {
    let trimmed = raw_key.trim();
    let b64 = trimmed
        .strip_prefix("VKPUB-")
        .ok_or_else(|| "Public key must start with VKPUB-".to_string())?;
    let bytes = URL_SAFE_NO_PAD
        .decode(b64)
        .map_err(|_| "Invalid VKPUB- base64url encoding".to_string())?;
    if bytes.len() != 65 || bytes[0] != 0x04 {
        return Err("Public key must be an uncompressed 65-byte ECDSA P-256 key".to_string());
    }
    let mut arr = [0u8; 65];
    arr.copy_from_slice(&bytes);
    Ok((arr, format!("VKPUB-{b64}")))
}

pub fn workspace_id_from_pub(raw_key: &str) -> Result<(String, String), String> {
    let (raw, canonical) = parse_vkpub(raw_key)?;
    let ws_id = format!("ws_{}", &sha256_hex(&raw)[..16]);
    Ok((ws_id, canonical))
}

fn consume_nonce(key: &str, now: i64) -> bool {
    static NONCES: OnceLock<Mutex<HashMap<String, i64>>> = OnceLock::new();
    let clean = key.trim();
    if clean.len() < 8 || clean.len() > 200 {
        return false;
    }
    let m = NONCES.get_or_init(|| Mutex::new(HashMap::new()));
    let Ok(mut guard) = m.lock() else {
        return false;
    };
    if guard.len() >= MAX_NONCE_CACHE {
        guard.retain(|_, ts| now.saturating_sub(*ts) <= NONCE_TTL_SECS);
        if guard.len() >= MAX_NONCE_CACHE {
            guard.clear();
        }
    }
    if let Some(prev) = guard.get(clean) {
        if now.saturating_sub(*prev) <= NONCE_TTL_SECS {
            return false;
        }
    }
    guard.insert(clean.to_string(), now);
    true
}

#[cfg(target_os = "windows")]
pub fn verify_ecdsa_p256(pub_key: &str, message: &[u8], sig_b64u: &str) -> Result<bool, String> {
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

    let (raw_pub, _) = parse_vkpub(pub_key)?;
    let mut sig = URL_SAFE_NO_PAD
        .decode(sig_b64u.trim())
        .map_err(|_| "Invalid signature base64url".to_string())?;
    if sig.len() != 64 {
        return Err("Signature must be 64 bytes (ECDSA P-256 R||S)".to_string());
    }

    let mut hash = sha256_bytes(message);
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
pub fn verify_ecdsa_p256(_pub_key: &str, _message: &[u8], _sig_b64u: &str) -> Result<bool, String> {
    Err("Windows CNG ECDSA P-256 verification is only available on Windows".to_string())
}

pub fn canonical_auth_message(method: &str, path: &str, ts: i64, nonce: &str) -> String {
    format!(
        "VK-AUTH-V1\n{}\n{}\n{}\n{}",
        method.trim().to_ascii_uppercase(),
        path.trim(),
        ts,
        nonce.trim()
    )
}

pub fn canonical_command_message(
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

fn check_auth_signature(
    method: &str,
    path: &str,
    pub_key: &str,
    ts: i64,
    nonce: &str,
    sig: &str,
) -> Result<(String, String), String> {
    let now = Utc::now().timestamp();
    if (now - ts).abs() > MAX_CLOCK_SKEW_SECS {
        return Err("Request timestamp expired".to_string());
    }
    let (ws_id, canonical_pub) = workspace_id_from_pub(pub_key)?;
    let msg = canonical_auth_message(method, path, ts, nonce);
    if !verify_ecdsa_p256(&canonical_pub, msg.as_bytes(), sig)? {
        return Err("Invalid ECDSA P-256 signature".to_string());
    }
    let nonce_key = format!("auth:{ws_id}:{}", nonce.trim());
    if !consume_nonce(&nonce_key, now) {
        return Err("Replayed or invalid nonce".to_string());
    }
    Ok((ws_id, canonical_pub))
}

pub fn register_workspace(
    pub_key: &str,
    ts: i64,
    nonce: &str,
    sig: &str,
) -> Result<serde_json::Value, String> {
    let (ws_id, canonical_pub) = check_auth_signature(
        "POST",
        "/api/v1/edr/console/workspaces",
        pub_key,
        ts,
        nonce,
        sig,
    )?;
    let now = Utc::now().timestamp();
    let created_at = {
        let mut g = store().write().unwrap();
        let entry = g
            .workspaces
            .entry(ws_id.clone())
            .or_insert_with(|| ConsoleWorkspace {
                workspace_id: ws_id.clone(),
                public_key: canonical_pub.clone(),
                created_at: now,
                devices: HashMap::new(),
            });
        let ca = entry.created_at;
        save_store(&g);
        ca
    };
    Ok(serde_json::json!({
        "ok": true,
        "workspace_id": ws_id,
        "public_key": canonical_pub,
        "created_at": created_at,
    }))
}

pub fn verify_request_auth(
    method: &str,
    path: &str,
    pub_key: &str,
    ts: i64,
    nonce: &str,
    sig: &str,
) -> Result<String, String> {
    let (ws_id, _) = check_auth_signature(method, path, pub_key, ts, nonce, sig)?;
    let g = store().read().unwrap();
    if !g.workspaces.contains_key(&ws_id) {
        return Err("Workspace not registered".to_string());
    }
    Ok(ws_id)
}

pub fn get_workspace(workspace_id: &str) -> Option<serde_json::Value> {
    let g = store().read().unwrap();
    let ws = g.workspaces.get(workspace_id)?;
    let now = Utc::now().timestamp();
    let mut devices: Vec<serde_json::Value> = ws
        .devices
        .values()
        .map(|d| {
            let online = now.saturating_sub(d.last_seen) <= ONLINE_WINDOW_SECS;
            let recent_cmds: Vec<&SignedRemoteCommand> = d.commands.iter().rev().take(25).collect();
            serde_json::json!({
                "machine_id": d.machine_id,
                "hostname": d.hostname,
                "os_version": d.os_version,
                "agent_version": d.agent_version,
                "protection_paused": d.protection_paused,
                "memory_mb": (d.memory_mb * 10.0).round() / 10.0,
                "first_seen": d.first_seen,
                "last_seen": d.last_seen,
                "online": online,
                "quarantine_count": d.quarantine_items.len(),
                "quarantine_items": d.quarantine_items,
                "commands": recent_cmds,
            })
        })
        .collect();
    devices.sort_by(|a, b| b["last_seen"].as_i64().cmp(&a["last_seen"].as_i64()));
    Some(serde_json::json!({
        "ok": true,
        "workspace_id": ws.workspace_id,
        "public_key": ws.public_key,
        "created_at": ws.created_at,
        "devices": devices,
    }))
}

pub fn device_belongs_to_workspace(workspace_id: &str, machine_id: &str) -> bool {
    let g = store().read().unwrap();
    g.workspaces
        .get(workspace_id)
        .is_some_and(|ws| ws.devices.contains_key(machine_id.trim()))
}

pub fn remove_device(workspace_id: &str, machine_id: &str) -> Result<(), String> {
    let mid = machine_id.trim();
    let mut g = store().write().unwrap();
    let ws = g
        .workspaces
        .get_mut(workspace_id)
        .ok_or_else(|| "Workspace not found".to_string())?;
    if ws.devices.remove(mid).is_none() {
        return Err("Device not paired to this workspace".to_string());
    }
    save_store(&g);
    Ok(())
}

fn validate_command_payload(action: &str, params_json: &str) -> Result<(), String> {
    if !ALLOWED_ACTIONS.contains(&action) {
        return Err(format!("Unsupported action: {action}"));
    }
    let val: serde_json::Value = serde_json::from_str(params_json)
        .map_err(|e| format!("params_json must be valid JSON: {e}"))?;
    match action {
        "pause_protection" | "resume_protection" => Ok(()),
        "kill_process" => {
            let pid = val.get("pid").and_then(|v| v.as_u64()).unwrap_or(0);
            if pid <= 4 || pid > u32::MAX as u64 {
                return Err("kill_process requires pid > 4".to_string());
            }
            Ok(())
        }
        "quarantine_restore" | "quarantine_delete" => {
            let name = val
                .get("file_name")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .unwrap_or("");
            if name.is_empty()
                || !name.ends_with(".hqf")
                || name.contains(['/', '\\'])
                || name.contains("..")
            {
                return Err("Invalid quarantine .hqf file_name".to_string());
            }
            Ok(())
        }
        "scan_path" => {
            let path = val
                .get("path")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .unwrap_or("");
            if path.is_empty() || path.len() > 512 {
                return Err("scan_path requires a valid path".to_string());
            }
            Ok(())
        }
        _ => Err("Unsupported action".to_string()),
    }
}

pub fn enqueue_signed_command(
    workspace_id: &str,
    machine_id: &str,
    req: EnqueueCommandReq,
) -> Result<SignedRemoteCommand, String> {
    let mid = machine_id.trim();
    let cmd_id = req.command_id.trim();
    if cmd_id.is_empty() || cmd_id.len() > 64 {
        return Err("Invalid command_id".to_string());
    }
    validate_command_payload(&req.action, &req.params_json)?;

    let now = Utc::now().timestamp();
    if (now - req.issued_at).abs() > MAX_CLOCK_SKEW_SECS {
        return Err("Command issued_at timestamp expired".to_string());
    }

    let pub_key = {
        let g = store().read().unwrap();
        let ws = g
            .workspaces
            .get(workspace_id)
            .ok_or_else(|| "Workspace not found".to_string())?;
        if !ws.devices.contains_key(mid) {
            return Err("Device not paired to this workspace".to_string());
        }
        ws.public_key.clone()
    };

    let msg = canonical_command_message(
        cmd_id,
        mid,
        &req.action,
        &req.params_json,
        req.issued_at,
        &req.nonce,
    );
    if !verify_ecdsa_p256(&pub_key, msg.as_bytes(), &req.signature)? {
        return Err("Invalid command ECDSA P-256 signature".to_string());
    }
    let nonce_key = format!("cmd:{workspace_id}:{mid}:{}", req.nonce.trim());
    if !consume_nonce(&nonce_key, now) {
        return Err("Replayed command nonce".to_string());
    }

    let cmd = SignedRemoteCommand {
        command_id: cmd_id.to_string(),
        action: req.action,
        params_json: req.params_json,
        issued_at: req.issued_at,
        nonce: req.nonce,
        signature: req.signature,
        status: "queued".to_string(),
        created_at: now,
        dispatched_at: None,
        finished_at: None,
        ok: None,
        output: String::new(),
    };

    let mut g = store().write().unwrap();
    let ws = g
        .workspaces
        .get_mut(workspace_id)
        .ok_or_else(|| "Workspace not found".to_string())?;
    let dev = ws
        .devices
        .get_mut(mid)
        .ok_or_else(|| "Device not paired to this workspace".to_string())?;

    let queued_count = dev.commands.iter().filter(|c| c.status == "queued").count();
    if queued_count >= MAX_PENDING_COMMANDS {
        return Err("Too many pending commands for this device".to_string());
    }
    dev.commands.push_back(cmd.clone());
    while dev.commands.len() > MAX_COMMAND_HISTORY {
        dev.commands.pop_front();
    }
    save_store(&g);
    Ok(cmd)
}

pub fn agent_heartbeat(
    req: AgentHeartbeatReq,
) -> Result<(String, Vec<SignedRemoteCommand>), String> {
    let mid = req.machine_id.trim();
    if mid.is_empty() || mid.len() > 128 {
        return Err("Invalid machine_id".to_string());
    }
    if req.agent_token.trim().len() < 32 {
        return Err("Invalid agent_token".to_string());
    }
    let (ws_id, canonical_pub) = workspace_id_from_pub(&req.public_key)?;
    let token_hash = sha256_hex(req.agent_token.trim().as_bytes());
    let now = Utc::now().timestamp();

    let mut g = store().write().unwrap();
    let ws = g
        .workspaces
        .entry(ws_id.clone())
        .or_insert_with(|| ConsoleWorkspace {
            workspace_id: ws_id.clone(),
            public_key: canonical_pub,
            created_at: now,
            devices: HashMap::new(),
        });

    let dev = ws
        .devices
        .entry(mid.to_string())
        .or_insert_with(|| PairedDevice {
            machine_id: mid.to_string(),
            agent_token_hash: token_hash.clone(),
            first_seen: now,
            ..Default::default()
        });

    if !ct_eq(&dev.agent_token_hash, &token_hash) {
        return Err("Agent token mismatch for paired machine_id".to_string());
    }

    dev.hostname = req.hostname.chars().take(128).collect();
    dev.os_version = req.os_version.chars().take(128).collect();
    dev.agent_version = req.agent_version.chars().take(64).collect();
    dev.protection_paused = req.protection_paused;
    dev.memory_mb = req.memory_mb;
    dev.last_seen = now;
    dev.quarantine_items = req.quarantine_items.into_iter().take(100).collect();

    let mut to_dispatch = Vec::new();
    for c in dev.commands.iter_mut() {
        if c.status == "queued" {
            c.status = "dispatched".to_string();
            c.dispatched_at = Some(now);
            to_dispatch.push(c.clone());
        }
    }
    save_store(&g);
    Ok((ws_id, to_dispatch))
}

pub fn agent_command_result(req: AgentCommandResultReq) -> Result<(), String> {
    let mid = req.machine_id.trim();
    let (ws_id, _) = workspace_id_from_pub(&req.public_key)?;
    let token_hash = sha256_hex(req.agent_token.trim().as_bytes());
    let now = Utc::now().timestamp();

    let mut g = store().write().unwrap();
    let ws = g
        .workspaces
        .get_mut(&ws_id)
        .ok_or_else(|| "Workspace not found".to_string())?;
    let dev = ws
        .devices
        .get_mut(mid)
        .ok_or_else(|| "Device not paired".to_string())?;
    if !ct_eq(&dev.agent_token_hash, &token_hash) {
        return Err("Unauthorized agent token".to_string());
    }
    let cmd = dev
        .commands
        .iter_mut()
        .find(|c| c.command_id == req.command_id.trim())
        .ok_or_else(|| "Command not found".to_string())?;
    cmd.status = if req.ok {
        "done".to_string()
    } else {
        "failed".to_string()
    };
    cmd.ok = Some(req.ok);
    cmd.output = req.output.chars().take(2000).collect();
    cmd.finished_at = Some(now);
    save_store(&g);
    Ok(())
}
