//! Host environment profile used by the API emulator.
//!
//! System-information APIs answer with values read from the machine running the
//! scanner (computer/user name, volume serial, processor count, system time, ...).
//! That keeps the emulated environment non-portable, like a real host, instead of a
//! set of constants a sample can fingerprint across runs.
//!
//! The profile is sanitized: if the host itself looks like a VM or a sandbox, the
//! hardcoded clean profile wins. Exposing VM markers would make an anti-VM check
//! bail out instead of continuing, which is the opposite of what a trace needs.

use std::sync::OnceLock;

pub const HARDCODED_ANTI_ANALYSIS_DEVICES: &[&str] = &[
    "titanhide",
    "sice",
    "ntice",
    "siwvid",
    "siwdebug",
    "syser",
    "syserboot",
    "syserdbgmsg",
    "ntfirevxd",
    "iceext",
    "regvxg",
    "regsys",
    "filevxg",
    "filem",
    "trw",
    "dbgmsg",
    "httpdebuggersdk",
    "extrem",
    "vboxguest",
    "vboxmouse",
    "vmci",
    "vmmemctl",
    "sandboxie",
    "sbiedll",
    "prochide",
];

const VM_MARKERS: &[&str] = &[
    "vmware",
    "virtualbox",
    "vbox",
    "qemu",
    "xen",
    "hyper-v",
    "hyperv",
    "parallels",
    "bochs",
    "innotek",
    "kvm",
    "virtual machine",
    "virtual pc",
    "sandbox",
    "cuckoo",
    "maltest",
    "malware",
    "virus",
    "wdagutilityaccount",
    "vmicheartbeat",
    "vmickvpexchange",
    "vmicvss",
    "vmicshutdown",
    "vmtoolsd",
    "vmsrvc",
    "vmusrvc",
];

const ANTI_ANALYSIS_MARKERS: &[&str] = &[
    "titanhide",
    "sice",
    "ntice",
    "siwvid",
    "siwdebug",
    "syser",
    "ntfirevxd",
    "iceext",
    "regvxg",
    "regsys",
    "filevxg",
    "dbgmsg",
    "httpdebugger",
    "extrem",
    "prochide",
    "sandboxie",
    "sbiedll",
    "ollydbg",
    "x64dbg",
    "x32dbg",
    "windbg",
    "immunity",
    "cheatengine",
];

const ENV_KEYS: &[&str] = &[
    "ALLUSERSPROFILE",
    "APPDATA",
    "CommonProgramFiles",
    "CommonProgramFiles(x86)",
    "CommonProgramW6432",
    "COMPUTERNAME",
    "ComSpec",
    "HOMEDRIVE",
    "HOMEPATH",
    "LOCALAPPDATA",
    "NUMBER_OF_PROCESSORS",
    "OS",
    "PATH",
    "PATHEXT",
    "PROCESSOR_ARCHITECTURE",
    "PROCESSOR_IDENTIFIER",
    "PROCESSOR_LEVEL",
    "PROCESSOR_REVISION",
    "ProgramData",
    "ProgramFiles",
    "ProgramFiles(x86)",
    "ProgramW6432",
    "PROMPT",
    "PUBLIC",
    "SystemDrive",
    "SystemRoot",
    "TEMP",
    "TMP",
    "USERDOMAIN",
    "USERNAME",
    "USERPROFILE",
    "windir",
];

#[derive(Debug, Clone)]
pub struct HostEnv {
    pub computer_name: String,
    pub user_name: String,
    pub windows_dir: String,
    pub system_dir: String,
    pub temp_dir: String,
    pub volume_serial: u32,
    pub volume_label: String,
    pub file_system_name: String,
    pub logical_drives: String,
    pub processor_count: u32,
    pub page_size: u32,
    pub allocation_granularity: u32,
    pub processor_arch_native: u16,
    pub processor_level: u16,
    pub processor_revision: u16,
    pub process_id: u32,
    pub thread_id: u32,
    pub tick_count: u32,
    pub system_time_ft: u64,
    pub qpc_frequency: u64,
    pub memory_load: u32,
    pub total_phys: u64,
    pub avail_phys: u64,
    pub total_page_file: u64,
    pub avail_page_file: u64,
    pub total_virtual: u64,
    pub avail_virtual: u64,
    pub os_major: u32,
    pub os_minor: u32,
    pub os_build: u32,
    pub os_platform_id: u32,
    pub os_csd: String,
    pub environment: Vec<(String, String)>,
    pub anti_analysis_devices: Vec<String>,
    pub host_services: Vec<String>,
    pub host_bios: Vec<String>,
    pub host_is_vm_like: bool,
    pub used_host_values: bool,
}

impl HostEnv {
    pub fn hardcoded() -> &'static HostEnv {
        static HARDCODED: OnceLock<HostEnv> = OnceLock::new();
        HARDCODED.get_or_init(HostEnv::hardcoded_owned)
    }

    pub fn profile() -> &'static HostEnv {
        static PROFILE: OnceLock<HostEnv> = OnceLock::new();
        PROFILE.get_or_init(HostEnv::detect)
    }

    pub fn hardcoded_owned() -> HostEnv {
        HostEnv {
            computer_name: "DESKTOP-7H3K2J9".to_string(),
            user_name: "user".to_string(),
            windows_dir: "C:\\Windows".to_string(),
            system_dir: "C:\\Windows\\system32".to_string(),
            temp_dir: "C:\\Users\\user\\AppData\\Local\\Temp\\".to_string(),
            volume_serial: 0x5A3C_91E2,
            volume_label: "Windows".to_string(),
            file_system_name: "NTFS".to_string(),
            logical_drives: "C:\\\0\0".to_string(),
            processor_count: 4,
            page_size: 0x1000,
            allocation_granularity: 0x1_0000,
            processor_arch_native: 9,
            processor_level: 6,
            processor_revision: 0x9E0A,
            process_id: 1234,
            thread_id: 1236,
            tick_count: 100_000,
            system_time_ft: 134_000_000_000_000_000,
            qpc_frequency: 10_000_000,
            memory_load: 47,
            total_phys: 8 * 1024 * 1024 * 1024,
            avail_phys: 4 * 1024 * 1024 * 1024,
            total_page_file: 16 * 1024 * 1024 * 1024,
            avail_page_file: 8 * 1024 * 1024 * 1024,
            total_virtual: 0x7FFF_FFFE_FFFF,
            avail_virtual: 0x7FFF_0000_0000,
            os_major: 10,
            os_minor: 0,
            os_build: 19045,
            os_platform_id: 2,
            os_csd: String::new(),
            environment: hardcoded_environment(),
            anti_analysis_devices: HARDCODED_ANTI_ANALYSIS_DEVICES
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            host_services: Vec::new(),
            host_bios: Vec::new(),
            host_is_vm_like: false,
            used_host_values: false,
        }
    }

    pub fn system_dir_for(&self, is_64: bool) -> String {
        if is_64 || self.processor_arch_native == 0 {
            return self.system_dir.clone();
        }
        if self.system_dir.to_ascii_lowercase().ends_with("\\system32") {
            let mut s = self.system_dir.clone();
            s.truncate(s.len() - "system32".len());
            s.push_str("SysWOW64");
            return s;
        }
        self.system_dir.clone()
    }

    pub fn is_anti_analysis_device(&self, leaf: &str) -> bool {
        let leaf = leaf.trim_end_matches('\0').to_ascii_lowercase();
        self.anti_analysis_devices
            .iter()
            .any(|d| d.trim_end_matches(".sys").eq_ignore_ascii_case(&leaf))
    }

    pub fn environment_block(&self, wide: bool) -> Vec<u8> {
        let mut out = Vec::new();
        for (k, v) in &self.environment {
            let line = format!("{k}={v}");
            if wide {
                for unit in line.encode_utf16() {
                    out.extend_from_slice(&unit.to_le_bytes());
                }
                out.extend_from_slice(&[0, 0]);
            } else {
                out.extend_from_slice(line.as_bytes());
                out.push(0);
            }
        }
        if wide {
            out.extend_from_slice(&[0, 0]);
        } else {
            out.push(0);
        }
        out
    }

    pub fn version_nt(&self) -> u32 {
        (self.os_major & 0xFF) | ((self.os_minor & 0xFF) << 8) | ((self.os_build & 0xFFFF) << 16)
    }

    pub fn summary(&self) -> String {
        format!(
            "{} | user={} | volume={:08X} {} {} | cpu={} page={:#x} gran={:#x} level={} rev={:#x} | pid={} tid={} tick={} | os={}.{}.{} | host_values={} vm_host={} | anti-analysis={}",
            self.computer_name,
            self.user_name,
            self.volume_serial,
            self.volume_label,
            self.file_system_name,
            self.processor_count,
            self.page_size,
            self.allocation_granularity,
            self.processor_level,
            self.processor_revision,
            self.process_id,
            self.thread_id,
            self.tick_count,
            self.os_major,
            self.os_minor,
            self.os_build,
            self.used_host_values,
            self.host_is_vm_like,
            self.anti_analysis_devices.len(),
        )
    }

    pub fn detect() -> HostEnv {
        #[cfg(windows)]
        {
            let mut host = detect_windows();
            let vm_like = host.looks_vm_like();
            host.host_is_vm_like = vm_like;
            if vm_like {
                let mut safe = HostEnv::hardcoded_owned();
                safe.host_is_vm_like = true;
                safe.host_services = std::mem::take(&mut host.host_services);
                safe.host_bios = std::mem::take(&mut host.host_bios);
                return safe;
            }
            host.used_host_values = true;
            let discovered: Vec<String> = host
                .host_services
                .iter()
                .filter(|s| is_anti_analysis_name(s))
                .cloned()
                .collect();
            for svc in discovered {
                if !host
                    .anti_analysis_devices
                    .iter()
                    .any(|d| d.eq_ignore_ascii_case(&svc))
                {
                    host.anti_analysis_devices.push(svc);
                }
            }
            return host;
        }
        #[cfg(not(windows))]
        {
            HostEnv::hardcoded_owned()
        }
    }

    fn looks_vm_like(&self) -> bool {
        let mut hay = String::new();
        hay.push_str(&self.computer_name);
        hay.push(' ');
        hay.push_str(&self.user_name);
        hay.push(' ');
        if let Some((_, v)) = self
            .environment
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("PROCESSOR_IDENTIFIER"))
        {
            hay.push_str(v);
        }
        for s in &self.host_services {
            hay.push(' ');
            hay.push_str(s);
        }
        for s in &self.host_bios {
            hay.push(' ');
            hay.push_str(s);
        }
        let hay = hay.to_ascii_lowercase();
        VM_MARKERS.iter().any(|m| hay.contains(m))
    }
}

fn is_anti_analysis_name(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    ANTI_ANALYSIS_MARKERS.iter().any(|m| name.contains(m))
}

fn hardcoded_environment() -> Vec<(String, String)> {
    ENV_KEYS
        .iter()
        .filter_map(|k| hardcoded_env_value(k).map(|v| ((*k).to_string(), v)))
        .collect()
}

fn hardcoded_env_value(key: &str) -> Option<String> {
    let user = "C:\\Users\\user";
    let computer = "DESKTOP-7H3K2J9";
    Some(
        match key {
            "ALLUSERSPROFILE" => "C:\\ProgramData".to_string(),
            "APPDATA" => format!("{user}\\AppData\\Roaming"),
            "CommonProgramFiles" => "C:\\Program Files\\Common Files".to_string(),
            "CommonProgramFiles(x86)" => "C:\\Program Files (x86)\\Common Files".to_string(),
            "CommonProgramW6432" => "C:\\Program Files\\Common Files".to_string(),
            "COMPUTERNAME" => computer.to_string(),
            "ComSpec" => "C:\\Windows\\system32\\cmd.exe".to_string(),
            "HOMEDRIVE" => "C:".to_string(),
            "HOMEPATH" => "\\Users\\user".to_string(),
            "LOCALAPPDATA" => format!("{user}\\AppData\\Local"),
            "NUMBER_OF_PROCESSORS" => "4".to_string(),
            "OS" => "Windows_NT".to_string(),
            "PATH" => "C:\\Windows\\system32;C:\\Windows;C:\\Windows\\System32\\Wbem;C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\".to_string(),
            "PATHEXT" => ".COM;.EXE;.BAT;.CMD;.VBS;.VBE;.JS;.JSE;.WSF;.WSH;.MSC".to_string(),
            "PROCESSOR_ARCHITECTURE" => "AMD64".to_string(),
            "PROCESSOR_IDENTIFIER" => "Intel64 Family 6 Model 158 Stepping 10, GenuineIntel".to_string(),
            "PROCESSOR_LEVEL" => "6".to_string(),
            "PROCESSOR_REVISION" => "9e0a".to_string(),
            "ProgramData" => "C:\\ProgramData".to_string(),
            "ProgramFiles" => "C:\\Program Files".to_string(),
            "ProgramFiles(x86)" => "C:\\Program Files (x86)".to_string(),
            "ProgramW6432" => "C:\\Program Files".to_string(),
            "PROMPT" => "$P$G".to_string(),
            "PUBLIC" => "C:\\Users\\Public".to_string(),
            "SystemDrive" => "C:".to_string(),
            "SystemRoot" => "C:\\Windows".to_string(),
            "TEMP" => format!("{user}\\AppData\\Local\\Temp"),
            "TMP" => format!("{user}\\AppData\\Local\\Temp"),
            "USERDOMAIN" => computer.to_string(),
            "USERNAME" => "user".to_string(),
            "USERPROFILE" => user.to_string(),
            "windir" => "C:\\Windows".to_string(),
            _ => return None,
        },
    )
}

fn detect_environment() -> Vec<(String, String)> {
    ENV_KEYS
        .iter()
        .filter_map(|k| {
            std::env::var(k)
                .ok()
                .filter(|v| !v.is_empty())
                .map(|v| ((*k).to_string(), v))
        })
        .collect()
}

fn wide_to_string(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end])
}

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(windows)]
fn detect_windows() -> HostEnv {
    let mut env = HostEnv::hardcoded_owned();

    if let Some(v) = win::computer_name() {
        env.computer_name = v;
    }
    if let Some(v) = win::user_name() {
        env.user_name = v;
    }
    if let Some(v) = win::windows_dir() {
        env.windows_dir = v;
    }
    if let Some(v) = win::system_dir() {
        env.system_dir = v;
    }
    if let Some(v) = win::temp_dir() {
        env.temp_dir = v;
    }
    let system_drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".to_string());
    if let Some((serial, label, fs)) = win::volume_info(&format!("{system_drive}\\")) {
        env.volume_serial = serial;
        if !label.is_empty() {
            env.volume_label = label;
        }
        if !fs.is_empty() {
            env.file_system_name = fs;
        }
    }
    if let Some(v) = win::logical_drives() {
        env.logical_drives = v;
    }
    if let Some(si) = win::system_info() {
        env.processor_count = si.number_of_processors.max(1);
        env.page_size = si.page_size;
        env.allocation_granularity = si.allocation_granularity;
        env.processor_arch_native = si.processor_architecture;
        env.processor_level = si.processor_level;
        env.processor_revision = si.processor_revision;
    }
    env.process_id = win::current_process_id();
    env.thread_id = win::current_thread_id();
    env.tick_count = win::tick_count();
    env.system_time_ft = win::system_time_ft();
    if let Some(f) = win::qpc_frequency() {
        env.qpc_frequency = f;
    }
    if let Some((load, total_phys, avail_phys, total_page, avail_page, total_virt, avail_virt)) =
        win::memory_status()
    {
        env.memory_load = load;
        env.total_phys = total_phys;
        env.avail_phys = avail_phys;
        env.total_page_file = total_page;
        env.avail_page_file = avail_page;
        env.total_virtual = total_virt;
        env.avail_virtual = avail_virt;
    }
    if let Some((major, minor, build, platform, csd)) = win::os_version() {
        env.os_major = major;
        env.os_minor = minor;
        env.os_build = build;
        env.os_platform_id = platform;
        env.os_csd = csd;
    }
    let detected = detect_environment();
    if !detected.is_empty() {
        env.environment = detected;
    }
    env.host_services = win::enumerate_services();
    env.host_bios = win::bios_strings();
    env
}

#[cfg(windows)]
mod win {
    use super::wide_to_string;

    type Hkey = isize;
    const HKEY_LOCAL_MACHINE: Hkey = 0x8000_0002u32 as isize;
    const KEY_READ: u32 = 0x0002_0019;
    const KEY_WOW64_64KEY: u32 = 0x0000_0100;
    const REG_SZ: u32 = 1;

    #[repr(C)]
    #[derive(Default, Clone, Copy)]
    pub struct SystemInfo {
        pub processor_architecture: u16,
        pub reserved: u16,
        pub page_size: u32,
        pub minimum_application_address: usize,
        pub maximum_application_address: usize,
        pub active_processor_mask: usize,
        pub number_of_processors: u32,
        pub processor_type: u32,
        pub allocation_granularity: u32,
        pub processor_level: u16,
        pub processor_revision: u16,
    }

    #[repr(C)]
    #[derive(Default, Clone, Copy)]
    struct MemoryStatusEx {
        length: u32,
        memory_load: u32,
        total_phys: u64,
        avail_phys: u64,
        total_page_file: u64,
        avail_page_file: u64,
        total_virtual: u64,
        avail_virtual: u64,
        avail_extended_virtual: u64,
    }

    #[repr(C)]
    struct OsVersionInfoW {
        size: u32,
        major: u32,
        minor: u32,
        build: u32,
        platform_id: u32,
        csd: [u16; 128],
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetNativeSystemInfo(lp_system_info: *mut SystemInfo);
        fn GetComputerNameW(lp_buffer: *mut u16, n_size: *mut u32) -> i32;
        fn GetVolumeInformationW(
            lp_root_path_name: *const u16,
            lp_volume_name_buffer: *mut u16,
            n_volume_name_size: u32,
            lp_volume_serial_number: *mut u32,
            lp_maximum_component_length: *mut u32,
            lp_file_system_flags: *mut u32,
            lp_file_system_name_buffer: *mut u16,
            n_file_system_name_size: u32,
        ) -> i32;
        fn GetLogicalDriveStringsW(n_buffer_length: u32, lp_buffer: *mut u16) -> u32;
        fn GetWindowsDirectoryW(lp_buffer: *mut u16, u_size: u32) -> u32;
        fn GetSystemDirectoryW(lp_buffer: *mut u16, u_size: u32) -> u32;
        fn GetTempPathW(n_buffer_length: u32, lp_buffer: *mut u16) -> u32;
        fn GetTickCount64() -> u64;
        fn GetCurrentProcessId() -> u32;
        fn GetCurrentThreadId() -> u32;
        fn GetSystemTimeAsFileTime(lp_system_time_as_file_time: *mut u64);
        fn QueryPerformanceFrequency(lp_frequency: *mut i64) -> i32;
        fn GlobalMemoryStatusEx(lp_buffer: *mut MemoryStatusEx) -> i32;
    }

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn GetUserNameW(lp_buffer: *mut u16, pcb_buffer: *mut u32) -> i32;
        fn RegOpenKeyExW(
            h_key: Hkey,
            lp_sub_key: *const u16,
            ul_options: u32,
            sam_desired: u32,
            phk_result: *mut Hkey,
        ) -> i32;
        fn RegEnumKeyExW(
            h_key: Hkey,
            dw_index: u32,
            lp_name: *mut u16,
            lpcch_name: *mut u32,
            lp_reserved: *mut u32,
            lp_class: *mut u16,
            lpcch_class: *mut u32,
            lpft_last_write_time: *mut u64,
        ) -> i32;
        fn RegQueryValueExW(
            h_key: Hkey,
            lp_value_name: *const u16,
            lp_reserved: *mut u32,
            lp_type: *mut u32,
            lp_data: *mut u8,
            lpcb_data: *mut u32,
        ) -> i32;
        fn RegCloseKey(h_key: Hkey) -> i32;
    }

    #[link(name = "ntdll")]
    unsafe extern "system" {
        fn RtlGetVersion(lp_version_information: *mut OsVersionInfoW) -> i32;
    }

    pub fn computer_name() -> Option<String> {
        let mut buf = [0u16; 256];
        let mut len = buf.len() as u32;
        let ok = unsafe { GetComputerNameW(buf.as_mut_ptr(), &mut len) };
        (ok != 0).then(|| wide_to_string(&buf[..len as usize]))
    }

    pub fn user_name() -> Option<String> {
        let mut buf = [0u16; 256];
        let mut len = buf.len() as u32;
        let ok = unsafe { GetUserNameW(buf.as_mut_ptr(), &mut len) };
        (ok != 0).then(|| wide_to_string(&buf[..len as usize]))
    }

    pub fn windows_dir() -> Option<String> {
        let mut buf = [0u16; 512];
        let n = unsafe { GetWindowsDirectoryW(buf.as_mut_ptr(), buf.len() as u32) };
        (n > 0 && n < buf.len() as u32).then(|| wide_to_string(&buf))
    }

    pub fn system_dir() -> Option<String> {
        let mut buf = [0u16; 512];
        let n = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) };
        (n > 0 && n < buf.len() as u32).then(|| wide_to_string(&buf))
    }

    pub fn temp_dir() -> Option<String> {
        let mut buf = [0u16; 512];
        let n = unsafe { GetTempPathW(buf.len() as u32, buf.as_mut_ptr()) };
        (n > 0 && n < buf.len() as u32).then(|| wide_to_string(&buf[..n as usize]))
    }

    pub fn volume_info(root: &str) -> Option<(u32, String, String)> {
        let root = super::to_wide(root);
        let mut label = [0u16; 256];
        let mut fs = [0u16; 64];
        let mut serial = 0u32;
        let mut max_comp = 0u32;
        let mut flags = 0u32;
        let ok = unsafe {
            GetVolumeInformationW(
                root.as_ptr(),
                label.as_mut_ptr(),
                label.len() as u32,
                &mut serial,
                &mut max_comp,
                &mut flags,
                fs.as_mut_ptr(),
                fs.len() as u32,
            )
        };
        (ok != 0).then(|| (serial, wide_to_string(&label), wide_to_string(&fs)))
    }

    pub fn logical_drives() -> Option<String> {
        let mut buf = [0u16; 1024];
        let n = unsafe { GetLogicalDriveStringsW(buf.len() as u32, buf.as_mut_ptr()) };
        if n == 0 || n as usize >= buf.len() {
            return None;
        }
        let mut s = String::from_utf16_lossy(&buf[..n as usize]);
        s.push('\0');
        Some(s)
    }

    pub fn system_info() -> Option<SystemInfo> {
        let mut si = SystemInfo::default();
        unsafe { GetNativeSystemInfo(&mut si) };
        (si.page_size != 0).then_some(si)
    }

    pub fn current_process_id() -> u32 {
        unsafe { GetCurrentProcessId() }
    }

    pub fn current_thread_id() -> u32 {
        unsafe { GetCurrentThreadId() }
    }

    pub fn tick_count() -> u32 {
        unsafe { GetTickCount64() as u32 }
    }

    pub fn system_time_ft() -> u64 {
        let mut ft = 0u64;
        unsafe { GetSystemTimeAsFileTime(&mut ft) };
        ft
    }

    pub fn qpc_frequency() -> Option<u64> {
        let mut f = 0i64;
        let ok = unsafe { QueryPerformanceFrequency(&mut f) };
        (ok != 0 && f > 0).then_some(f as u64)
    }

    pub fn memory_status() -> Option<(u32, u64, u64, u64, u64, u64, u64)> {
        let mut m = MemoryStatusEx {
            length: std::mem::size_of::<MemoryStatusEx>() as u32,
            ..MemoryStatusEx::default()
        };
        let ok = unsafe { GlobalMemoryStatusEx(&mut m) };
        (ok != 0).then(|| {
            (
                m.memory_load,
                m.total_phys,
                m.avail_phys,
                m.total_page_file,
                m.avail_page_file,
                m.total_virtual,
                m.avail_virtual,
            )
        })
    }

    pub fn os_version() -> Option<(u32, u32, u32, u32, String)> {
        let mut v = OsVersionInfoW {
            size: std::mem::size_of::<OsVersionInfoW>() as u32,
            major: 0,
            minor: 0,
            build: 0,
            platform_id: 0,
            csd: [0u16; 128],
        };
        let status = unsafe { RtlGetVersion(&mut v) };
        (status >= 0).then(|| {
            (
                v.major,
                v.minor,
                v.build,
                v.platform_id,
                wide_to_string(&v.csd),
            )
        })
    }

    pub fn enumerate_services() -> Vec<String> {
        let mut out = Vec::new();
        let path = super::to_wide("SYSTEM\\CurrentControlSet\\Services");
        let mut key: Hkey = 0;
        let rc = unsafe {
            RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                path.as_ptr(),
                0,
                KEY_READ | KEY_WOW64_64KEY,
                &mut key,
            )
        };
        if rc != 0 {
            return out;
        }
        let mut index = 0u32;
        loop {
            let mut name = [0u16; 256];
            let mut len = name.len() as u32;
            let rc = unsafe {
                RegEnumKeyExW(
                    key,
                    index,
                    name.as_mut_ptr(),
                    &mut len,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            };
            if rc != 0 {
                break;
            }
            out.push(wide_to_string(&name[..len as usize]));
            index += 1;
        }
        unsafe { RegCloseKey(key) };
        out
    }

    pub fn bios_strings() -> Vec<String> {
        let subkey = "HARDWARE\\DESCRIPTION\\System\\BIOS";
        [
            "SystemManufacturer",
            "SystemProductName",
            "SystemVersion",
            "BIOSVendor",
            "BaseBoardManufacturer",
        ]
        .iter()
        .filter_map(|value| reg_string(subkey, value))
        .collect()
    }

    fn reg_string(subkey: &str, value: &str) -> Option<String> {
        let subkey = super::to_wide(subkey);
        let value = super::to_wide(value);
        let mut key: Hkey = 0;
        let rc = unsafe {
            RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                subkey.as_ptr(),
                0,
                KEY_READ | KEY_WOW64_64KEY,
                &mut key,
            )
        };
        if rc != 0 {
            return None;
        }
        let mut ty = 0u32;
        let mut size = 0u32;
        let rc = unsafe {
            RegQueryValueExW(
                key,
                value.as_ptr(),
                std::ptr::null_mut(),
                &mut ty,
                std::ptr::null_mut(),
                &mut size,
            )
        };
        if rc != 0 || ty != REG_SZ || size < 2 {
            unsafe { RegCloseKey(key) };
            return None;
        }
        let mut buf = vec![0u8; size as usize];
        let rc = unsafe {
            RegQueryValueExW(
                key,
                value.as_ptr(),
                std::ptr::null_mut(),
                &mut ty,
                buf.as_mut_ptr(),
                &mut size,
            )
        };
        unsafe { RegCloseKey(key) };
        if rc != 0 {
            return None;
        }
        let units: Vec<u16> = buf
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        Some(wide_to_string(&units))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hardcoded_profile_is_stable() {
        let host = HostEnv::hardcoded();
        assert_eq!(host.user_name, "user");
        assert_eq!(host.volume_serial, 0x5A3C_91E2);
        assert!(host.logical_drives.ends_with("\0\0"));
        assert!(host.is_anti_analysis_device("TitanHide"));
    }

    #[test]
    fn environment_block_is_double_nul_terminated() {
        let host = HostEnv::hardcoded();
        assert!(host.environment_block(false).ends_with(&[0, 0]));
        assert!(host.environment_block(true).ends_with(&[0, 0, 0, 0]));
    }

    #[test]
    fn system_dir_follows_process_bitness() {
        let host = HostEnv::hardcoded();
        assert!(host.system_dir_for(true).ends_with("system32"));
        assert!(host.system_dir_for(false).ends_with("SysWOW64"));
    }

    #[test]
    fn profile_has_usable_values() {
        let host = HostEnv::profile();
        assert!(!host.computer_name.is_empty());
        assert!(!host.user_name.is_empty());
        assert!(host.processor_count >= 1);
        assert!(host.page_size >= 0x1000);
        assert!(host.qpc_frequency >= 1);
        assert!(!host.environment.is_empty());
        println!("{}", host.summary());
    }
}
