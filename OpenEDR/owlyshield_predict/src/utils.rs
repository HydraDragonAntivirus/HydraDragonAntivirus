use std::path::{Path, PathBuf};

use crate::process::ProcessRecord;

pub static LONG_TIME_FORMAT: &str = "%d/%m/%Y %H:%M:%S";
pub static FILE_TIME_FORMAT: &str = "%Y%m%d_%H%M%S";
pub static LOG_TIME_FORMAT: &str = "%b %d %H:%M:%S";

/// Returns the image path of a given PID using QueryFullProcessImageNameW.
pub fn process_image_path(pid: u32) -> Option<PathBuf> {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Threading::{
        OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
        QueryFullProcessImageNameW,
    };
    use windows::core::PWSTR;

    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
        if handle.is_invalid() || handle.0 == 0 {
            return None;
        }
        let mut buf = vec![0u16; 1024];
        let mut size = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(
            handle,
            PROCESS_NAME_WIN32,
            PWSTR(buf.as_mut_ptr()),
            &mut size,
        );
        let _ = CloseHandle(handle);
        if ok.as_bool() && size > 0 {
            Some(PathBuf::from(String::from_utf16_lossy(
                &buf[..size as usize],
            )))
        } else {
            None
        }
    }
}

/// Returns true if the process at `pid` is a trusted companion component of the
/// EDR install: i.e. its image lives in the same directory tree as this service.
fn is_own_companion_process(pid: u32) -> bool {
    // Get our own install root (directory containing this service exe).
    let own_dir = match std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
    {
        Some(d) => d,
        None => return false,
    };

    match process_image_path(pid) {
        Some(img) => {
            // Accept any process whose image is anywhere inside our install root.
            img.starts_with(&own_dir)
        }
        None => false,
    }
}

/// Core Windows processes an antivirus must never terminate or quarantine by
/// itself: terminating them breaks the user's desktop/session (the reported
/// explorer.exe MLE_PSW_STEALER false positive kept closing File Explorer) and
/// a heuristic verdict on one of them is always a false positive.
pub fn protected_system_path_reason(path: &Path) -> Option<String> {
    let norm = path
        .to_string_lossy()
        .replace('/', "\\")
        .to_ascii_lowercase();
    let base = norm.rsplit('\\').next().unwrap_or("");
    let in_windows = norm.starts_with(r"c:\windows\\")
        || norm.starts_with(r"\\?\c:\windows\\")
        || norm.contains("\\windows\\");
    if !in_windows {
        return None;
    }
    // Shell / session / security processes: never ours to kill from a
    // behavioral verdict, even when they read a browser profile (explorer
    // thumbnailers, backup agents, etc.).
    const ALWAYS: &[&str] = &[
        "explorer.exe",
        "winlogon.exe",
        "userinit.exe",
        "lsass.exe",
        "services.exe",
        "smss.exe",
        "csrss.exe",
        "wininit.exe",
        "svchost.exe",
        "dwm.exe",
        "logonui.exe",
        "consent.exe",
    ];
    if ALWAYS.contains(&base) {
        return Some(format!("protected Windows system process ({base})"));
    }
    let in_system_dir = norm.contains("\\windows\\system32\\")
        || norm.contains("\\windows\\syswow64\\")
        || norm.contains("\\windows\\winsxs\\");
    const SYSTEM_DIR: &[&str] = &[
        "taskhostw.exe",
        "sihost.exe",
        "searchhost.exe",
        "shellexperiencehost.exe",
        "startmenuexperiencehost.exe",
        "runtimebroker.exe",
        "ctfmon.exe",
        "spoolsv.exe",
        "audiodg.exe",
        "fontdrvhost.exe",
        "securityhealthservice.exe",
        "msmpeng.exe",
        "msiexec.exe",
        "wuauclt.exe",
    ];
    if in_system_dir && SYSTEM_DIR.contains(&base) {
        return Some(format!("protected Windows system process ({base})"));
    }
    None
}

pub fn protected_process_reason(pid: u32, fallback_path: Option<&Path>) -> Option<String> {
    if pid == 0 {
        return Some("PID 0 is not a terminable user process".to_string());
    }

    if pid == 4 {
        return Some("PID 4 is the Windows System process".to_string());
    }

    if is_process_marked_critical(pid) {
        return Some("Windows marks this process as critical".to_string());
    }

    if is_own_companion_process(pid) {
        return Some("Process is a trusted EDR companion (same install directory)".to_string());
    }

    let img = fallback_path
        .map(PathBuf::from)
        .or_else(|| process_image_path(pid));
    if let Some(img) = img {
        if let Some(reason) = protected_system_path_reason(&img) {
            return Some(reason);
        }
    }

    None
}

fn is_process_marked_critical(pid: u32) -> bool {
    use windows::Win32::Foundation::{BOOL, CloseHandle};
    use windows::Win32::System::Threading::{
        IsProcessCritical, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    unsafe {
        if let Ok(handle) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) {
            if !handle.is_invalid() && handle.0 != 0 {
                let mut critical = BOOL(0);
                let critical_res = IsProcessCritical(handle, &mut critical);
                let _ = CloseHandle(handle);
                return critical_res.as_bool() && critical.as_bool();
            }
        }
    }

    false
}

pub fn protected_process_record_reason(proc: &ProcessRecord) -> Option<String> {
    for pid in &proc.pids {
        if let Some(reason) = protected_process_reason(*pid, None) {
            return Some(format!("PID {}: {}", pid, reason));
        }
    }
    None
}

pub fn suspicious_critical_process_record_reason(proc: &ProcessRecord) -> Option<String> {
    for pid in &proc.pids {
        let image = if proc.exepath.as_os_str().is_empty() {
            proc.appname.clone()
        } else {
            proc.exepath.display().to_string()
        };

        if let Some(reason) = suspicious_critical_process_reason(
            *pid,
            &image,
            proc.is_signed,
            proc.has_valid_signature,
        ) {
            return Some(reason);
        }
    }

    None
}

pub fn suspicious_critical_process_reason(
    pid: u32,
    image_display: &str,
    is_signed: bool,
    has_valid_signature: bool,
) -> Option<String> {
    if !is_process_marked_critical(pid) || has_valid_signature {
        return None;
    }

    let normalized_image = if image_display.trim().is_empty() {
        "<unknown>"
    } else {
        image_display
    };
    let signature_state = if is_signed {
        "signed but not trusted"
    } else {
        "unsigned"
    };

    Some(format!(
        "PID {} ({}) is marked critical and the image is {}",
        pid, normalized_image, signature_state
    ))
}

pub fn resolve_process_path(pid: u32) -> Option<PathBuf> {
    if pid == 0 {
        return None;
    }

    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Threading::{
        OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
        QueryFullProcessImageNameW,
    };

    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if let Ok(h) = handle {
            if h.is_invalid() || h.0 == 0 {
                return None;
            }

            let mut buffer = vec![0u16; 1024];
            let mut size = buffer.len() as u32;
            let res = QueryFullProcessImageNameW(
                h,
                PROCESS_NAME_WIN32,
                ::windows::core::PWSTR(buffer.as_mut_ptr()),
                &mut size,
            );
            CloseHandle(h);

            if res.as_bool() && size > 0 {
                let path = String::from_utf16_lossy(&buffer[..size as usize]);
                if !path.trim().is_empty() {
                    return Some(PathBuf::from(path));
                }
            }
        }
    }
    None
}

pub fn format_process_descriptor_with_fallback(pid: u32, fallback_path: Option<&Path>) -> String {
    let fallback = fallback_path.and_then(|path| {
        if path.as_os_str().is_empty() {
            None
        } else {
            let text = path.display().to_string();
            if text.trim().is_empty() || text == "UNKNOWN" {
                None
            } else {
                Some(text)
            }
        }
    });

    let path = fallback
        .or_else(|| resolve_process_path(pid).map(|p| p.display().to_string()))
        .unwrap_or_else(|| "<unknown>".to_string());

    format!("{pid}:{path}")
}

/// Check if a process is still alive by its PID.
pub fn is_process_alive(pid: u32) -> bool {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if let Ok(h) = handle {
            CloseHandle(h);
            true
        } else {
            false
        }
    }
}

/// Validate the client connecting to a named pipe by its process path or PID.
///
/// # Safety
/// This function is unsafe because it interacts with raw handles and Windows API calls.
/// The caller must ensure that `pipe_handle` is a valid, open handle to a named pipe.
///
/// Used to authenticate the external HydraDragonFirewall.exe producer on the
/// `HydraNetEvent` pipe (a real cross-process channel). The OpenEDR telemetry
/// channel is in-process and does NOT use a pipe anymore.
pub unsafe fn validate_pipe_client(
    pipe_handle: ::windows::Win32::Foundation::HANDLE,
    expected_path: Option<&str>,
    allow_kernel: bool,
) -> bool {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Pipes::GetNamedPipeClientProcessId;
    use windows::Win32::System::ProcessStatus::GetModuleFileNameExA;
    use windows::Win32::System::Threading::{
        OpenProcess, PROCESS_QUERY_INFORMATION, PROCESS_VM_READ,
    };

    let mut client_pid: u32 = 0;
    if !unsafe { GetNamedPipeClientProcessId(pipe_handle, &mut client_pid) }.as_bool() {
        return false;
    }

    if allow_kernel && client_pid == 4 {
        return true;
    }

    if let Some(expected) = expected_path {
        let expected_lc = expected.replace('/', "\\").to_ascii_lowercase();
        let is_full_path = Path::new(expected).is_absolute();

        if let Some(path) = resolve_process_path(client_pid) {
            let resolved = path
                .to_string_lossy()
                .replace('/', "\\")
                .to_ascii_lowercase();
            if is_full_path {
                if resolved == expected_lc {
                    return true;
                }
            } else {
                if resolved.ends_with(&expected_lc) {
                    return true;
                }
            }
        }

        if let Ok(h_proc) = unsafe {
            OpenProcess(
                PROCESS_QUERY_INFORMATION | PROCESS_VM_READ,
                false,
                client_pid,
            )
        } {
            let mut buffer = [0u8; 1024];
            let len = unsafe { GetModuleFileNameExA(h_proc, None, &mut buffer) };
            let _ = unsafe { CloseHandle(h_proc) };
            if len > 0 {
                let path = String::from_utf8_lossy(&buffer[..len as usize])
                    .replace('/', "\\")
                    .to_ascii_lowercase();
                if is_full_path {
                    if path == expected_lc {
                        return true;
                    }
                } else {
                    if path.ends_with(&expected_lc) {
                        return true;
                    }
                }
            }
        }
    }

    false
}

/// Read an entire file with full sharing permissions (`FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE`).
/// Essential for real-time AV file scanning so files currently open by other processes (copy, download, write)
/// do not fail with ERROR_SHARING_VIOLATION.
pub fn read_file_shared(path: &Path) -> std::io::Result<Vec<u8>> {
    use std::fs::OpenOptions;
    use std::io::Read;
    #[cfg(windows)]
    use std::os::windows::fs::OpenOptionsExt;

    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    {
        // 7 = FILE_SHARE_READ (1) | FILE_SHARE_WRITE (2) | FILE_SHARE_DELETE (4)
        options.share_mode(7);
    }
    let mut file = options.open(path)?;
    let mut buf = Vec::new();
    file.read_to_end(&mut buf)?;
    Ok(buf)
}

/// Directory containing the loaded DLL module (owlyshield_ransom.dll or owlyshield_predict.dll),
/// or the running executable.
pub fn current_module_dir() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        use windows::Win32::System::LibraryLoader::{GetModuleFileNameW, GetModuleHandleW};
        use windows::core::PCWSTR;
        for dll_name in ["owlyshield_ransom.dll\0", "owlyshield_predict.dll\0"] {
            let wide: Vec<u16> = dll_name.encode_utf16().collect();
            if let Ok(h_mod) = unsafe { GetModuleHandleW(PCWSTR(wide.as_ptr())) } {
                if !h_mod.is_invalid() && h_mod.0 != 0 {
                    let mut buf = vec![0u16; 1024];
                    let len = unsafe { GetModuleFileNameW(h_mod, &mut buf) };
                    if len > 0 {
                        use std::os::windows::ffi::OsStringExt;
                        let os_str = std::ffi::OsString::from_wide(&buf[..len as usize]);
                        let p = PathBuf::from(os_str);
                        if let Some(parent) = p.parent() {
                            return Some(parent.to_path_buf());
                        }
                    }
                }
            }
        }
    }
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
}
