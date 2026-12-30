pub mod apk;
pub mod auth_timestamp;
pub mod cidr;
pub mod clam;
pub mod decompiled_strings;
pub mod diagnostics;
pub mod domain_intel;
pub mod embedded_url;
pub mod engine;
pub mod hayabusa_scanner;
pub mod hosts;
pub mod memtrack;
pub mod ml;
pub mod pe_strings;
pub mod ptm_registry;
pub mod report;
pub mod signers;
pub mod string_rules;
pub mod url_rules;
pub mod yara;

/// HydraDragonSig deterministic file-content signature engine (external
/// Yamdle/YAML rules, daachorse matcher, pefile-rs PE parsing).
/// Registry/signer helpers are intentionally absent: those live in the
/// dedicated pipeline crates, not in the portable static engine.
pub use hydradragonsig;

use std::ffi::{CStr, CString};
use std::os::raw::c_char;
use std::path::{Path, PathBuf};
use std::sync::{OnceLock, RwLock};

use sha2::Digest;

use engine::StaticEngine;

static GLOBAL_ENGINE: OnceLock<RwLock<StaticEngine>> = OnceLock::new();

/// Signer rules loaded on their own, without the rest of the engine.
///
/// The Authenticode trust check needs no ClamAV database, no YARA rules and no
/// models - only the signer lists, the signer+hash whitelist and WinVerifyTrust.
/// Routing it through get_or_init_engine() made every per-module trust check
/// wait for the whole engine, which is what stalled the enrichment pool during
/// startup. The signer lists are a few hundred small YAML files and the `.xf` is
/// under a megabyte, so they load in milliseconds and the trust answer is
/// available immediately, and stays available while the heavy components are
/// still loading.
static EARLY_SIGNERS: OnceLock<crate::signers::SignerDb> = OnceLock::new();
static EARLY_SIGNERS_START: OnceLock<()> = OnceLock::new();

fn signers_db() -> Option<&'static crate::signers::SignerDb> {
    let _ = EARLY_SIGNERS_START.get_or_init(|| {
        let dir = resolve_resource_root(None);
        let mut db = crate::signers::SignerDb::load_from_dir(&dir.join("signer_rules"));
        db.load_benign_whitelist(
            &dir.join("xorfilter_rules")
                .join(crate::signers::BENIGN_XF),
        );
        let _ = EARLY_SIGNERS.set(db);
    });
    EARLY_SIGNERS.get()
}

/// 1 once the full engine has finished loading, 0 while it is still loading.
/// Never blocks, and the answer does not depend on the caller being willing to
/// wait - so a caller can skip the engine entirely and let the other scanners
/// decide instead of queueing behind the load.
#[unsafe(no_mangle)]
pub extern "C" fn openedr_static_is_ready() -> u32 {
    u32::from(GLOBAL_ENGINE.get().is_some())
}

fn get_dll_directory() -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::ffi::OsStringExt;
        use windows::Win32::Foundation::HMODULE;
        use windows::Win32::System::LibraryLoader::{
            GetModuleFileNameW, GetModuleHandleExW,
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
            GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
        };
        use windows::core::PCWSTR;

        let mut hmodule = HMODULE::default();
        let ok = unsafe {
            GetModuleHandleExW(
                GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                PCWSTR(get_dll_directory as *const () as *const u16),
                &mut hmodule,
            )
        };
        if ok.is_ok() && !hmodule.is_invalid() {
            let mut buf = [0u16; 1024];
            let len = unsafe {
                GetModuleFileNameW(
                    Some(hmodule),
                    &mut buf,
                )
            };
            if len > 0 {
                let path = PathBuf::from(std::ffi::OsString::from_wide(&buf[..len as usize]));
                if let Some(parent) = path.parent() {
                    return parent.to_path_buf();
                }
            }
        }
    }
    std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
}

fn has_engine_resources(root: &Path) -> bool {
    for name in [
        "models",
        "database",
        "yara_rules",
        "signer_rules",
        "hydradragonsig_rules",
        "registry_rules",
        "xorfilter_rules",
        "url_rules",
    ] {
        if root.join(name).is_dir() {
            return true;
        }
    }
    false
}

fn resolve_resource_root(base_dir: Option<PathBuf>) -> PathBuf {
    let mut candidates = Vec::new();

    // 1. Explicitly provided base directory
    if let Some(dir) = base_dir.as_ref() {
        candidates.push(dir.clone());
        if let Some(parent) = dir.parent() {
            candidates.push(parent.join("OpenEDR"));
            candidates.push(parent.to_path_buf());
        }
    }

    // 2. DLL directory itself and parent
    let dll_dir = get_dll_directory();
    candidates.push(dll_dir.clone());
    if let Some(parent) = dll_dir.parent() {
        candidates.push(parent.join("OpenEDR"));
    }

    // 3. Current running executable directory and parent
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            candidates.push(parent.to_path_buf());
            if let Some(grandparent) = parent.parent() {
                candidates.push(grandparent.join("OpenEDR"));
            }
        }
    }

    // 4. ProgramFiles standard installation path
    if let Ok(pf) = std::env::var("ProgramFiles") {
        let pf_path = PathBuf::from(pf).join("HydraDragonAntivirus").join("OpenEDR");
        candidates.push(pf_path);
    }

    // 5. Check candidates in order
    for candidate in &candidates {
        if has_engine_resources(candidate) {
            diagnostics::log("resource-root-found", &format!("found at: {}", candidate.display()));
            return candidate.clone();
        }
    }

    diagnostics::log("resource-root-fallback", &format!("fallback to: {}", dll_dir.display()));
    base_dir.unwrap_or(dll_dir)
}

/// Marker string used in the JSON report when the engine is not up yet.
const ENGINE_LOADING: &str = "engine-loading";

/// The engine if it has finished loading, without ever waiting for it.
///
/// This used to block: the first caller ran StaticEngine::init() inline and every
/// other caller parked on the OnceLock for the whole duration. That is what made
/// the engine a global gate on the event pipeline - a scan request could not
/// proceed until the whole engine was up, and on a slow machine that was the
/// entire startup stall.
///
/// Now nothing waits. A caller that arrives early gets Err(ENGINE_LOADING) and
/// can decide what to do about it; libedr records the path and re-scans it once
/// `openedr_static_is_ready()` flips to 1, so skipping costs a retry rather than
/// a detection.
fn try_get_engine() -> Result<&'static RwLock<StaticEngine>, String> {
    GLOBAL_ENGINE
        .get()
        .ok_or_else(|| ENGINE_LOADING.to_string())
}

/// Blocks until the engine is loaded, running the load if nobody has yet.
/// Only for callers that genuinely cannot proceed without it.
fn get_or_init_engine(base_dir: Option<PathBuf>) -> Result<&'static RwLock<StaticEngine>, String> {
    if let Some(engine) = GLOBAL_ENGINE.get() {
        return Ok(engine);
    }

    let dir = resolve_resource_root(base_dir);
    let engine = StaticEngine::init(&dir);
    let rwlock = RwLock::new(engine);
    let _ = GLOBAL_ENGINE.set(rwlock);
    Ok(GLOBAL_ENGINE.get().expect("GLOBAL_ENGINE must be set"))
}

fn to_c_string(s: String) -> *mut c_char {
    CString::new(s).unwrap_or_default().into_raw()
}

fn error_json(msg: &str) -> *mut c_char {
    let err = serde_json::json!({
        "error": true,
        "message": msg
    });
    to_c_string(err.to_string())
}

/// Initialize the static scanner engine explicitly with a custom rules/database directory.
/// If base_rules_dir is NULL, defaults to looking for directories next to the loaded DLL.
///
/// Returns 0 as soon as the load has been STARTED, or -1 if it could not be.
/// It does not wait for the load to finish: the engine takes a long time (the
/// ClamAV database, the YARA rules and the ML models), and a caller that blocked
/// here would hold up whatever called it. Query openedr_static_is_ready() for
/// the current state instead.
#[unsafe(no_mangle)]
pub extern "C" fn openedr_static_init(base_rules_dir: *const c_char) -> i32 {
    let path = if !base_rules_dir.is_null() {
        match unsafe { CStr::from_ptr(base_rules_dir) }.to_str() {
            Ok(s) => Some(PathBuf::from(s)),
            Err(_) => return -1,
        }
    } else {
        None
    };

    if GLOBAL_ENGINE.get().is_some() {
        return 0;
    }

    // One loader, ever. If a load is already running, this call is a no-op - which
    // is what keeps a second openedr_static_init from starting a duplicate load.
    static LOAD_STARTED: OnceLock<()> = OnceLock::new();
    let started = LOAD_STARTED.get_or_init(|| {
        std::thread::spawn(|| {
            let t0 = std::time::Instant::now();
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                get_or_init_engine(path)
            }));
            match result {
                Ok(Ok(_)) => diagnostics::log(
                    "init-done",
                    &format!("engine ready in {}ms", t0.elapsed().as_millis()),
                ),
                Ok(Err(e)) => diagnostics::log("init-failed", &e),
                Err(_) => diagnostics::log("init-panic", "static engine initialization panicked"),
            }
        });
    });
    let _ = started;
    0
}

/// Scan a file on disk by its path.
/// Returns a JSON-formatted string allocated on the heap. Caller MUST free using `openedr_static_free_string`.
#[unsafe(no_mangle)]
pub extern "C" fn openedr_static_scan_file(file_path: *const c_char) -> *mut c_char {
    if file_path.is_null() {
        return error_json("file_path pointer is null");
    }

    let path_str = match unsafe { CStr::from_ptr(file_path) }.to_str() {
        Ok(s) => s.to_string(),
        Err(_) => return error_json("Invalid UTF-8 in file_path"),
    };

    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let engine_lock = match try_get_engine() {
            Ok(lock) => lock,
            Err(e) => return error_json(&format!("Failed to initialize engine: {}", e)),
        };

        let engine = match engine_lock.read() {
            Ok(guard) => guard,
            Err(_) => return error_json("Engine lock poisoned"),
        };

        let report = engine.scan_file(Path::new(&path_str));
        match serde_json::to_string_pretty(&report) {
            Ok(json) => to_c_string(json),
            Err(e) => error_json(&format!("JSON serialization error: {}", e)),
        }
    }));

    match result {
        Ok(ptr) => ptr,
        Err(_) => error_json("Panic occurred during static scan"),
    }
}

/// Scan a file on disk and return results in Elastic Common Schema (ECS 8.x) JSON format.
/// Returns a JSON-formatted string allocated on the heap. Caller MUST free using `openedr_static_free_string`.
#[unsafe(no_mangle)]
pub extern "C" fn openedr_static_scan_file_ecs(file_path: *const c_char) -> *mut c_char {
    if file_path.is_null() {
        return error_json("file_path pointer is null");
    }

    let path_str = match unsafe { CStr::from_ptr(file_path) }.to_str() {
        Ok(s) => s.to_string(),
        Err(_) => return error_json("Invalid UTF-8 in file_path"),
    };

    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let engine_lock = match try_get_engine() {
            Ok(lock) => lock,
            Err(e) => return error_json(&format!("Failed to initialize engine: {}", e)),
        };

        let engine = match engine_lock.read() {
            Ok(guard) => guard,
            Err(_) => return error_json("Engine lock poisoned"),
        };

        let report = engine.scan_file(Path::new(&path_str));
        match report.to_ecs_json_pretty() {
            Ok(json) => to_c_string(json),
            Err(e) => error_json(&format!("ECS JSON serialization error: {}", e)),
        }
    }));

    match result {
        Ok(ptr) => ptr,
        Err(_) => error_json("Panic occurred during static scan"),
    }
}

/// Scan a live process' committed readable memory by PID (Windows only).
/// `pid`: target process id. `max_mb`: total-bytes cap (0 = default 256 MiB).
/// Read-only snapshots; nothing is executed. Per region: ClamAV + YARA
/// (+ PE expert for MZ-start regions). No hydradragonemu recursion, no signer.
/// Returns a JSON-formatted string allocated on the heap. Caller MUST free using `openedr_static_free_string`.
#[unsafe(no_mangle)]
pub extern "C" fn openedr_static_scan_pid(pid: u32, max_mb: u64) -> *mut c_char {
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let engine_lock = match try_get_engine() {
            Ok(lock) => lock,
            Err(e) => return error_json(&format!("Failed to initialize engine: {}", e)),
        };

        let engine = match engine_lock.read() {
            Ok(guard) => guard,
            Err(_) => return error_json("Engine lock poisoned"),
        };

        let report = engine.scan_pid(pid, max_mb);
        match serde_json::to_string_pretty(&report) {
            Ok(json) => to_c_string(json),
            Err(e) => error_json(&format!("JSON serialization error: {}", e)),
        }
    }));

    match result {
        Ok(ptr) => ptr,
        Err(_) => error_json("Panic occurred during process memory scan"),
    }
}

/// Scan a buffer in memory.
/// `data`: pointer to byte slice.
/// `len`: length of data.
/// `file_name`: optional virtual filename for extension detection (can be NULL).
/// Returns a JSON-formatted string allocated on the heap. Caller MUST free using `openedr_static_free_string`.
#[unsafe(no_mangle)]
pub extern "C" fn openedr_static_scan_bytes(
    data: *const u8,
    len: usize,
    file_name: *const c_char,
) -> *mut c_char {
    if data.is_null() || len == 0 {
        return error_json("data buffer is null or empty");
    }

    let name = if !file_name.is_null() {
        unsafe { CStr::from_ptr(file_name) }.to_str().unwrap_or("sample.bin").to_string()
    } else {
        "sample.bin".to_string()
    };

    let slice = unsafe { std::slice::from_raw_parts(data, len) };

    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let engine_lock = match get_or_init_engine(None) {
            Ok(lock) => lock,
            Err(e) => return error_json(&format!("Failed to initialize engine: {}", e)),
        };

        let engine = match engine_lock.read() {
            Ok(guard) => guard,
            Err(_) => return error_json("Engine lock poisoned"),
        };

        let report = engine.scan_bytes(slice, &name);
        match serde_json::to_string_pretty(&report) {
            Ok(json) => to_c_string(json),
            Err(e) => error_json(&format!("JSON serialization error: {}", e)),
        }
    }));

    match result {
        Ok(ptr) => ptr,
        Err(_) => error_json("Panic occurred during bytes scan"),
    }
}



/// Check a registry path against the PTM puaRegPaths indicator list.
/// Returns a JSON-formatted string allocated on the heap. Caller MUST free using `openedr_static_free_string`.
#[unsafe(no_mangle)]
pub extern "C" fn openedr_static_check_registry(reg_path: *const c_char) -> *mut c_char {
    if reg_path.is_null() {
        return error_json("reg_path pointer is null");
    }

    let path_str = match unsafe { CStr::from_ptr(reg_path) }.to_str() {
        Ok(s) => s,
        Err(_) => return error_json("Invalid UTF-8 in reg_path"),
    };

    let engine_lock = match get_or_init_engine(None) {
        Ok(lock) => lock,
        Err(e) => return error_json(&format!("Failed to initialize engine: {}", e)),
    };

    let engine = match engine_lock.read() {
        Ok(guard) => guard,
        Err(_) => return error_json("Engine lock poisoned"),
    };

    let report = engine.check_registry(path_str);
    match serde_json::to_string_pretty(&report) {
        Ok(json) => to_c_string(json),
        Err(e) => error_json(&format!("JSON serialization error: {}", e)),
    }
}

/// PUM check for one registry write (key path + value name + data) when
/// openedr_static.dll is the engine (no openedr_cloud.dll): the same
/// hydradragonsig `pum_registry_rules.yaml` the cloud uses, evaluated in this
/// process. Same `RegistryContentCheckReport` JSON as the cloud path.
/// Returns a JSON-formatted string allocated on the heap. Caller MUST free using `openedr_static_free_string`.
#[unsafe(no_mangle)]
pub extern "C" fn openedr_static_check_registry_content(
    key_path: *const c_char,
    value_name: *const c_char,
    value_data: *const c_char,
) -> *mut c_char {
    if key_path.is_null() {
        return error_json("key_path pointer is null");
    }
    let key_path_str = match unsafe { CStr::from_ptr(key_path) }.to_str() {
        Ok(s) => s,
        Err(_) => return error_json("Invalid UTF-8 in key_path"),
    };
    let value_name_str = if value_name.is_null() {
        ""
    } else {
        unsafe { CStr::from_ptr(value_name) }.to_str().unwrap_or("")
    };
    let value_data_str = if value_data.is_null() {
        ""
    } else {
        unsafe { CStr::from_ptr(value_data) }.to_str().unwrap_or("")
    };

    let engine_lock = match get_or_init_engine(None) {
        Ok(lock) => lock,
        Err(e) => return error_json(&format!("Failed to initialize engine: {}", e)),
    };
    let engine = match engine_lock.read() {
        Ok(guard) => guard,
        Err(_) => return error_json("Engine lock poisoned"),
    };

    let report = engine.check_registry_content(key_path_str, value_name_str, value_data_str);
    match serde_json::to_string_pretty(&report) {
        Ok(json) => to_c_string(json),
        Err(e) => error_json(&format!("JSON serialization error: {}", e)),
    }
}

/// Returns 1 when the shared static engine loaded the URL tree model.
#[unsafe(no_mangle)]
pub extern "C" fn openedr_static_url_model_loaded() -> u32 {
    let engine_lock = match try_get_engine() {
        Ok(lock) => lock,
        Err(_) => return 0,
    };
    let engine = match engine_lock.read() {
        Ok(guard) => guard,
        Err(_) => return 0,
    };
    engine.url_model_loaded() as u32
}

/// Scan a URL for phishing/malware (ML + CIDR).
/// Returns a JSON-formatted string allocated on the heap. Caller MUST free using `openedr_static_free_string`.
#[unsafe(no_mangle)]
pub extern "C" fn openedr_static_scan_url(url: *const c_char) -> *mut c_char {
    if url.is_null() {
        return error_json("url pointer is null");
    }

    let url_str = match unsafe { CStr::from_ptr(url) }.to_str() {
        Ok(s) => s,
        Err(_) => return error_json("Invalid UTF-8 in url"),
    };

    let engine_lock = match get_or_init_engine(None) {
        Ok(lock) => lock,
        Err(e) => return error_json(&format!("Failed to initialize engine: {}", e)),
    };

    let engine = match engine_lock.read() {
        Ok(guard) => guard,
        Err(_) => return error_json("Engine lock poisoned"),
    };

    let (prob, is_malicious, whitelisted, blacklisted) = engine.scan_url(url_str);
    let verdict = if blacklisted || is_malicious {
        "Malicious"
    } else if whitelisted {
        "Clean"
    } else {
        "Clean"
    };

    let report = serde_json::json!({
        "target_url": url_str,
        "verdict": verdict,
        "malware_probability": prob,
        "is_malicious": is_malicious,
        "whitelisted": whitelisted,
        "blacklisted": blacklisted,
    });

    match serde_json::to_string_pretty(&report) {
        Ok(json) => to_c_string(json),
        Err(e) => error_json(&format!("JSON serialization error: {}", e)),
    }
}

/// Full URL threat inspection via Rust YAML Threat Engine (web parity:
/// `web_inspect_url`). `liveness_code`: 0=unknown, 1=active, 2=inactive/dead.
/// Returns JSON report. Caller MUST free using `openedr_static_free_string`.
#[unsafe(no_mangle)]
pub extern "C" fn openedr_static_inspect_url(url: *const c_char, liveness_code: i32) -> *mut c_char {
    openedr_static_inspect_url_content(url, liveness_code, std::ptr::null())
}

/// Full URL + page-content inspection (web parity: `web_inspect_url_content`).
/// `content` may be NULL (same as `openedr_static_inspect_url`).
/// Returns JSON report. Caller MUST free using `openedr_static_free_string`.
#[unsafe(no_mangle)]
pub extern "C" fn openedr_static_inspect_url_content(
    url: *const c_char,
    liveness_code: i32,
    content: *const c_char,
) -> *mut c_char {
    if url.is_null() {
        return error_json("url pointer is null");
    }
    let url_str = match unsafe { CStr::from_ptr(url) }.to_str() {
        Ok(s) => s.to_string(),
        Err(_) => return error_json("Invalid UTF-8 in url"),
    };
    let body: Option<String> = if content.is_null() {
        None
    } else {
        match unsafe { CStr::from_ptr(content) }.to_str() {
            Ok(s) => Some(s.to_string()),
            Err(_) => return error_json("Invalid UTF-8 in content"),
        }
    };

    let engine_lock = match get_or_init_engine(None) {
        Ok(lock) => lock,
        Err(e) => return error_json(&format!("Failed to initialize engine: {}", e)),
    };
    let engine = match engine_lock.read() {
        Ok(guard) => guard,
        Err(_) => return error_json("Engine lock poisoned"),
    };

    let report = engine.inspect_url_with_content(&url_str, liveness_code, body.as_deref());
    match serde_json::to_string_pretty(&report) {
        Ok(json) => to_c_string(json),
        Err(e) => error_json(&format!("JSON serialization error: {}", e)),
    }
}

fn take_c_bytes(ptr: *const u8, len: usize) -> Option<Vec<u8>> {
    if len == 0 {
        return Some(Vec::new());
    }
    if ptr.is_null() || len > 256 * 1024 * 1024 {
        return None;
    }
    Some(unsafe { std::slice::from_raw_parts(ptr, len) }.to_vec())
}

/// Load a tree-model bundle from memory: kind 1=JS, 2=URL, 3=APK, 4=master, 5=PE inner, 6=PE shell.
/// Returns 1 on success, 0 on parse failure.
#[unsafe(no_mangle)]
pub extern "C" fn openedr_static_load_model(kind: u32, data: *const u8, len: usize) -> i32 {
    let Some(bytes) = take_c_bytes(data, len) else {
        return 0;
    };
    let engine_lock = match get_or_init_engine(None) {
        Ok(lock) => lock,
        Err(_) => return 0,
    };
    let mut engine = match engine_lock.write() {
        Ok(guard) => guard,
        Err(_) => return 0,
    };
    engine.load_model(kind, &bytes) as i32
}

/// Load one compiled YARA `.yrc` bundle (web parity). Returns 1/0.
#[unsafe(no_mangle)]
pub extern "C" fn openedr_static_load_yara(data: *const u8, len: usize) -> i32 {
    let Some(bytes) = take_c_bytes(data, len) else {
        return 0;
    };
    let engine_lock = match get_or_init_engine(None) {
        Ok(lock) => lock,
        Err(_) => return 0,
    };
    let mut engine = match engine_lock.write() {
        Ok(guard) => guard,
        Err(_) => return 0,
    };
    engine.load_yara(&bytes) as i32
}

/// Compile one YARA source document (web parity). Returns 1/0.
#[unsafe(no_mangle)]
pub extern "C" fn openedr_static_load_yara_src(data: *const u8, len: usize) -> i32 {
    let Some(bytes) = take_c_bytes(data, len) else {
        return 0;
    };
    let text = match String::from_utf8(bytes) {
        Ok(s) => s,
        Err(_) => return 0,
    };
    let engine_lock = match get_or_init_engine(None) {
        Ok(lock) => lock,
        Err(_) => return 0,
    };
    let mut engine = match engine_lock.write() {
        Ok(guard) => guard,
        Err(_) => return 0,
    };
    engine.add_yara_source(&text) as i32
}

/// Load hydradragonsig string-rule YAML (web parity). Returns rule count or -1.
#[unsafe(no_mangle)]
pub extern "C" fn openedr_static_set_string_rules(data: *const u8, len: usize) -> i32 {
    let Some(bytes) = take_c_bytes(data, len) else {
        return -1;
    };
    let text = match String::from_utf8(bytes) {
        Ok(s) => s,
        Err(_) => return -1,
    };
    let engine_lock = match get_or_init_engine(None) {
        Ok(lock) => lock,
        Err(_) => return -1,
    };
    let mut engine = match engine_lock.write() {
        Ok(guard) => guard,
        Err(_) => return -1,
    };
    engine.set_string_rules(&text)
}

#[unsafe(no_mangle)]
pub extern "C" fn openedr_static_set_registry_rules(data: *const u8, len: usize) -> i32 {
    openedr_static_set_string_rules(data, len)
}


/// Load custom YAML URL threat rules (web parity). Returns rule count or -1.
#[unsafe(no_mangle)]
pub extern "C" fn openedr_static_load_url_rules(data: *const u8, len: usize) -> i32 {
    let Some(bytes) = take_c_bytes(data, len) else {
        return -1;
    };
    let text = match String::from_utf8(bytes) {
        Ok(s) => s,
        Err(_) => return -1,
    };
    let engine_lock = match get_or_init_engine(None) {
        Ok(lock) => lock,
        Err(_) => return -1,
    };
    let mut engine = match engine_lock.write() {
        Ok(guard) => guard,
        Err(_) => return -1,
    };
    match engine.load_url_rules(&text) {
        Ok(n) => n as i32,
        Err(_) => -1,
    }
}

/// Add a subdomain to the unwhitelist set (web parity). Returns 1/0.
#[unsafe(no_mangle)]
pub extern "C" fn openedr_static_add_unwhitelisted_subdomain(host: *const c_char) -> i32 {
    if host.is_null() {
        return 0;
    }
    let host_str = match unsafe { CStr::from_ptr(host) }.to_str() {
        Ok(s) => s.to_string(),
        Err(_) => return 0,
    };
    let engine_lock = match get_or_init_engine(None) {
        Ok(lock) => lock,
        Err(_) => return 0,
    };
    let mut engine = match engine_lock.write() {
        Ok(guard) => guard,
        Err(_) => return 0,
    };
    engine.add_unwhitelisted_subdomain(&host_str);
    1
}

/// Check if a subdomain is unwhitelisted (web parity). Returns 1/0.
#[unsafe(no_mangle)]
pub extern "C" fn openedr_static_is_unwhitelisted_subdomain(host: *const c_char) -> i32 {
    if host.is_null() {
        return 0;
    }
    let host_str = match unsafe { CStr::from_ptr(host) }.to_str() {
        Ok(s) => s,
        Err(_) => return 0,
    };
    let engine_lock = match get_or_init_engine(None) {
        Ok(lock) => lock,
        Err(_) => return 0,
    };
    let engine = match engine_lock.read() {
        Ok(guard) => guard,
        Err(_) => return 0,
    };
    engine.is_unwhitelisted_subdomain(host_str) as i32
}

/// APK tree-bundle readiness (web parity: 1 = `apk_trees.bin` loaded).
#[unsafe(no_mangle)]
pub extern "C" fn openedr_static_apk_loaded() -> u32 {
    match try_get_engine() {
        Ok(lock) => match lock.read() {
            Ok(engine) => engine.apk_ml_loaded() as u32,
            Err(_) => 0,
        },
        Err(_) => 0,
    }
}

fn signer_flag(f: impl FnOnce(&engine::StaticEngine) -> bool) -> u32 {
    match try_get_engine() {
        Ok(lock) => match lock.read() {
            Ok(engine) => f(&engine) as u32,
            Err(_) => 0,
        },
        Err(_) => 0,
    }
}

/// Single-authority signer checks over `signer_rules/` YAMLs.
/// `signer`: NUL-terminated UTF-8 display name (e.g. "Microsoft Corporation").
/// Returns 1 when matched, 0 otherwise (null/invalid input -> 0).
/// Consumed by owlyshield_predict instead of parsing YAMLs a second time.
#[unsafe(no_mangle)]
pub extern "C" fn openedr_static_is_trusted_signer(signer: *const c_char) -> u32 {
    if signer.is_null() {
        return 0;
    }
    let name = match unsafe { CStr::from_ptr(signer) }.to_str() {
        Ok(s) => s,
        Err(_) => return 0,
    };
    signer_flag(|e| e.is_trusted_signer(name))
}

/// Authenticode + `signer_rules` check for one file, without scanning it.
///
/// Returns a bitmask:
///   1 = file has a valid Authenticode signature
///   2 = signer matches `signer_rules/` trusted vendors
///   4 = signer matches `signer_rules/` malicious vendors
///   8 = SHA-256 is in the benign whitelist (`.xf`)
///
/// The signer subject is written to `out_signer` when non-null; release it with
/// `openedr_static_free_string`.
///
/// Why this exists: the signature check is the single authority for "is this
/// file trusted", but it was only reachable through `openedr_static_scan_file`,
/// which couples it to a full ClamAV/YARA/ML pass. A caller that only needs the
/// trust answer therefore had two bad options - pay for a scan it did not want,
/// or (as libedr's per-module classification did) skip verification entirely for
/// the modules it declined to scan. The check is cached in signers.rs, so
/// repeat calls for the same path are cheap.
#[unsafe(no_mangle)]
pub extern "C" fn openedr_static_check_file_signature(
    file_path: *const c_char,
    out_signer: *mut *mut c_char,
) -> u32 {
    if file_path.is_null() {
        return 0;
    }
    let Ok(path_str) = (unsafe { CStr::from_ptr(file_path) }).to_str() else {
        return 0;
    };

    let mut flags = 0u32;
    let mut signer: Option<String> = None;

    // Deliberately NOT get_or_init_engine(): the trust answer needs the signer
    // lists, the benign whitelist and WinVerifyTrust, nothing else. Going through
    // the engine made every per-module trust check queue behind the full load,
    // which is what turned the enrichment pool into a wait at startup.
    if let Some(db) = signers_db() {
        let info = crate::signers::verify_authenticode(Path::new(path_str));
        if info.is_signed {
            flags |= 1;
        }
        let win_trust_trusted = info.is_trusted;
        signer = info.signer_name;
        if let Some(ref s) = signer {
            if win_trust_trusted && db.is_trusted(s) {
                flags |= 2;
            }
            if db.is_malicious(s) {
                flags |= 4;
            }
            // The whitelist is keyed on the digest alone, so it needs no signer —
            // but a malicious/PUA vendor vetoes it, matching the scan path where
            // the vendor hit is already a detection and the whitelist is gated on
            // an empty detection list.
            let vetoed = db.is_malicious(s) || db.is_pua(s);
            if !vetoed && db.benign_loaded() {
                if let Ok(data) = std::fs::read(path_str) {
                    let sha256_hex = hex::encode(sha2::Sha256::digest(&data));
                    if db.is_benign(&sha256_hex) {
                        flags |= 8;
                    }
                }
            }
        }
    }

    if !out_signer.is_null() {
        unsafe {
            *out_signer = to_c_string(signer.unwrap_or_default());
        }
    }
    flags
}

/// Returns 1 when `signer` matches `malicious_vendors.yaml`.
#[unsafe(no_mangle)]
pub extern "C" fn openedr_static_is_malicious_signer(signer: *const c_char) -> u32 {
    if signer.is_null() {
        return 0;
    }
    let name = match unsafe { CStr::from_ptr(signer) }.to_str() {
        Ok(s) => s,
        Err(_) => return 0,
    };
    signer_flag(|e| e.is_malicious_signer(name))
}

/// Returns 1 when `signer` matches `pua_vendors.yaml`.
#[unsafe(no_mangle)]
pub extern "C" fn openedr_static_is_pua_signer(signer: *const c_char) -> u32 {
    if signer.is_null() {
        return 0;
    }
    let name = match unsafe { CStr::from_ptr(signer) }.to_str() {
        Ok(s) => s,
        Err(_) => return 0,
    };
    signer_flag(|e| e.is_pua_signer(name))
}

/// Install the signer+hash benign whitelist (BinaryFuse16 `.xf` bytes) at
/// runtime. Returns 1 on success, 0 on a parse failure.
///
/// Web parity (`web_load_benign_whitelist`): a deployer that ships the `.xf`
/// outside the resource root can push it here instead. Keys must be
/// `<signer>|<sha256>` — the same lines the offline builder writes.
#[unsafe(no_mangle)]
pub extern "C" fn openedr_static_load_benign_whitelist(data: *const u8, len: usize) -> i32 {
    let Some(bytes) = take_c_bytes(data, len) else {
        return 0;
    };
    let engine_lock = match get_or_init_engine(None) {
        Ok(lock) => lock,
        Err(_) => return 0,
    };
    let mut engine = match engine_lock.write() {
        Ok(guard) => guard,
        Err(_) => return 0,
    };
    engine.load_benign_whitelist(&bytes) as i32
}

/// Install the Tranco 1M URL/domain/IP whitelist (BinaryFuse16 `.xf` bytes) at
/// runtime. Returns 1 on success, 0 on a parse failure.
///
/// Web parity (`web_load_url_whitelist`): a deployer that ships the `.xf`
/// outside `xorfilter_rules/` can push it here instead. While it is absent the
/// embedded-URL layer still scores every harvested URL — it just has no
/// exclusion list to soften well-known hosts.
#[unsafe(no_mangle)]
pub extern "C" fn openedr_static_load_url_whitelist(data: *const u8, len: usize) -> i32 {
    let Some(bytes) = take_c_bytes(data, len) else {
        return 0;
    };
    let engine_lock = match get_or_init_engine(None) {
        Ok(lock) => lock,
        Err(_) => return 0,
    };
    let mut engine = match engine_lock.write() {
        Ok(guard) => guard,
        Err(_) => return 0,
    };
    engine.load_url_whitelist(&bytes) as i32
}

/// Scan a Windows EVTX log file for threat events using Hayabusa rules.
/// Returns a JSON-formatted string allocated on the heap. Caller MUST free using `openedr_static_free_string`.
#[unsafe(no_mangle)]
pub extern "C" fn openedr_static_scan_evtx(evtx_path: *const c_char) -> *mut c_char {
    if evtx_path.is_null() {
        return error_json("evtx_path pointer is null");
    }

    let path_str = match unsafe { CStr::from_ptr(evtx_path) }.to_str() {
        Ok(s) => s.to_string(),
        Err(_) => return error_json("Invalid UTF-8 in evtx_path"),
    };

    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let engine_lock = match get_or_init_engine(None) {
            Ok(lock) => lock,
            Err(e) => return error_json(&format!("Failed to initialize engine: {}", e)),
        };

        let engine = match engine_lock.read() {
            Ok(guard) => guard,
            Err(_) => return error_json("Engine lock poisoned"),
        };

        let matches = engine.scan_evtx(Path::new(&path_str));
        match serde_json::to_string_pretty(&matches) {
            Ok(json) => to_c_string(json),
            Err(e) => error_json(&format!("JSON serialization error: {}", e)),
        }
    }));

    match result {
        Ok(ptr) => ptr,
        Err(_) => error_json("Panic occurred during EVTX scan"),
    }
}

/// Scan all live Windows system event logs (winevt/Logs) for threat events using Hayabusa rules.
/// Returns a JSON-formatted string allocated on the heap. Caller MUST free using `openedr_static_free_string`.
#[unsafe(no_mangle)]
pub extern "C" fn openedr_static_scan_system_events() -> *mut c_char {
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let engine_lock = match get_or_init_engine(None) {
            Ok(lock) => lock,
            Err(e) => return error_json(&format!("Failed to initialize engine: {}", e)),
        };

        let engine = match engine_lock.read() {
            Ok(guard) => guard,
            Err(_) => return error_json("Engine lock poisoned"),
        };

        let matches = engine.scan_system_events();
        match serde_json::to_string_pretty(&matches) {
            Ok(json) => to_c_string(json),
            Err(e) => error_json(&format!("JSON serialization error: {}", e)),
        }
    }));

    match result {
        Ok(ptr) => ptr,
        Err(_) => error_json("Panic occurred during live event logs scan"),
    }
}

/// Check if the Windows hosts file has any modifications compared to default template.
/// `hosts_path`: optional custom hosts file path (can be NULL to check standard C:\Windows\System32\drivers\etc\hosts).
/// Returns a JSON-formatted string allocated on the heap. Caller MUST free using `openedr_static_free_string`.
#[unsafe(no_mangle)]
pub extern "C" fn openedr_static_check_hosts_file(hosts_path: *const c_char) -> *mut c_char {
    let custom_p = if !hosts_path.is_null() {
        match unsafe { CStr::from_ptr(hosts_path) }.to_str() {
            Ok(s) => Some(PathBuf::from(s)),
            Err(_) => return error_json("Invalid UTF-8 in hosts_path"),
        }
    } else {
        None
    };

    let report = hosts::check_hosts_file(custom_p.as_deref());
    match serde_json::to_string_pretty(&report) {
        Ok(json) => to_c_string(json),
        Err(e) => error_json(&format!("JSON serialization error: {}", e)),
    }
}

/// Restore the Windows hosts file back to the clean default Microsoft Windows template.
/// `hosts_path`: optional custom hosts file path (can be NULL for default).
/// `create_backup`: 1 to create timestamped .backup file, 0 to overwrite without backup.
/// Returns a JSON-formatted string allocated on the heap. Caller MUST free using `openedr_static_free_string`.
#[unsafe(no_mangle)]
pub extern "C" fn openedr_static_restore_hosts_file(hosts_path: *const c_char, create_backup: i32) -> *mut c_char {
    let custom_p = if !hosts_path.is_null() {
        match unsafe { CStr::from_ptr(hosts_path) }.to_str() {
            Ok(s) => Some(PathBuf::from(s)),
            Err(_) => return error_json("Invalid UTF-8 in hosts_path"),
        }
    } else {
        None
    };

    let report = hosts::restore_hosts_file(custom_p.as_deref(), create_backup != 0);
    match serde_json::to_string_pretty(&report) {
        Ok(json) => to_c_string(json),
        Err(e) => error_json(&format!("JSON serialization error: {}", e)),
    }
}

/// Set ML detection thresholds across all models (PE, JS, APK).
/// Pass -1.0 or any value outside [0.50, 0.9999] to leave unchanged / keep current.
/// `pe_inner` is used as the unified PE threshold; `pe_shell` is accepted for backward
/// compatibility (the higher of the two valid values wins).
#[unsafe(no_mangle)]
pub extern "C" fn openedr_static_set_ml_thresholds(
    pe_inner: f32,
    pe_shell: f32,
    js: f32,
    apk: f32,
) {
    let opt = |v: f32| if (0.50..=0.9999).contains(&v) { Some(v) } else { None };
    let pe = opt(pe_inner).or(opt(pe_shell));
    if pe.is_some() {
        engine::set_pe_threshold(pe);
    }
    let (j_val, a_val) = (opt(js), opt(apk));
    if j_val.is_some() || a_val.is_some() {
        engine::set_ml_thresholds(j_val, a_val);
    }
}

/// Retrieve currently active ML detection thresholds across all models.
/// `pe_inner` and `pe_shell` both receive the unified PE threshold.
#[unsafe(no_mangle)]
pub extern "C" fn openedr_static_get_ml_thresholds(
    pe_inner: *mut f32,
    pe_shell: *mut f32,
    js: *mut f32,
    apk: *mut f32,
) {
    unsafe {
        let pe = engine::pe_tree_threshold();
        if !pe_inner.is_null() {
            *pe_inner = pe;
        }
        if !pe_shell.is_null() {
            *pe_shell = pe;
        }
        if !js.is_null() {
            *js = engine::js_tree_threshold();
        }
        if !apk.is_null() {
            *apk = engine::apk_tree_threshold();
        }
    }
}

/// Free a C-string allocated and returned by openedr_static.
#[unsafe(no_mangle)]
pub extern "C" fn openedr_static_free_string(s: *mut c_char) {
    if !s.is_null() {
        unsafe {
            let _ = CString::from_raw(s);
        }
    }
}
