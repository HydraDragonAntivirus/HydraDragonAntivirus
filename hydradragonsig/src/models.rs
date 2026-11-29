use chrono::{DateTime, Utc};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::BTreeMap;
use std::hash::Hash;
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    #[serde(alias = "Info", alias = "INFO")]
    Info,
    #[serde(alias = "Low", alias = "LOW")]
    Low,
    #[serde(alias = "Medium", alias = "MEDIUM")]
    Medium,
    #[serde(alias = "High", alias = "HIGH")]
    High,
    #[serde(alias = "Critical", alias = "CRITICAL")]
    Critical,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[derive(Default)]
pub enum Verdict {
    #[serde(alias = "Trusted", alias = "TRUSTED")]
    Trusted,
    #[serde(alias = "Clean", alias = "CLEAN")]
    #[default]
    Clean,
    #[serde(alias = "Suspicious", alias = "SUSPICIOUS")]
    Suspicious,
    #[serde(alias = "Pua", alias = "PUA")]
    Pua,
    #[serde(alias = "Malware", alias = "MALWARE")]
    Malware,
}

/// SDK-style scan result codes for programmatic integration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ScanResultCode {
    #[default]
    Ok = 0,
    Heuristic = 1,
    Malicious = 2,
    Unwanted = 3,
    GeneralError = -1,
    WrongHandle = -2,
    UnknownHandle = -3,
    PathTooLong = -4,
    OpenError = -5,
    FileTooLarge = -6,
    UnsupportedFormat = -7,
}

impl ScanResultCode {
    pub fn as_i32(self) -> i32 {
        self as i32
    }

    pub fn from_i32(value: i32) -> Option<Self> {
        match value {
            0 => Some(Self::Ok),
            1 => Some(Self::Heuristic),
            2 => Some(Self::Malicious),
            3 => Some(Self::Unwanted),
            -1 => Some(Self::GeneralError),
            -2 => Some(Self::WrongHandle),
            -3 => Some(Self::UnknownHandle),
            -4 => Some(Self::PathTooLong),
            -5 => Some(Self::OpenError),
            -6 => Some(Self::FileTooLarge),
            -7 => Some(Self::UnsupportedFormat),
            _ => None,
        }
    }

    pub fn is_clean(self) -> bool {
        matches!(self, Self::Ok)
    }

    pub fn is_infected(self) -> bool {
        matches!(self, Self::Heuristic | Self::Malicious | Self::Unwanted)
    }

    pub fn is_error(self) -> bool {
        (self as i32) < 0
    }

    pub fn from_verdict(verdict: Verdict) -> Self {
        match verdict {
            Verdict::Trusted => Self::Ok,
            Verdict::Clean => Self::Ok,
            Verdict::Suspicious => Self::Heuristic,
            Verdict::Pua => Self::Unwanted,
            Verdict::Malware => Self::Malicious,
        }
    }
}

impl Serialize for ScanResultCode {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_i32(self.as_i32())
    }
}

impl<'de> Deserialize<'de> for ScanResultCode {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = i32::deserialize(deserializer)?;
        Ok(Self::from_i32(value).unwrap_or(Self::GeneralError))
    }
}

/// SDK-style unpacking/archive extraction configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnpackConfig {
    /// Maximum size of archive being unpacked (bytes)
    pub max_archive_size: u64,
    /// Maximum depth of container extraction
    pub max_archive_depth: u32,
    /// Enable ZIP/archive unpacking
    pub enable_archives: bool,
    /// Enable installer unpacking (NSIS, InnoSetup, etc.)
    pub enable_installers: bool,
    /// Enable container format unpacking (ISO, VHD, etc.)
    pub enable_containers: bool,
    /// Stop checking archive on first detected threat
    pub break_on_threat: bool,
}

impl Default for UnpackConfig {
    fn default() -> Self {
        Self {
            max_archive_size: 2048 * 1024 * 1024, // 2 GB
            max_archive_depth: 5,
            enable_archives: true,
            enable_installers: false,
            enable_containers: false,
            break_on_threat: true,
        }
    }
}

/// SDK-style core initialization options.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoreInitOptions {
    /// Stop checking archive on detected threats
    pub break_archive_scan: bool,
    /// Run core in debug mode with verbose logging
    pub debug_mode: bool,
    /// Load reduced signature base for faster initialization
    pub load_simple: bool,
    /// Enable heuristic analysis
    pub enable_heuristics: bool,
    /// Enable behavioral detection
    pub enable_behavioral: bool,
}

impl Default for CoreInitOptions {
    fn default() -> Self {
        Self {
            break_archive_scan: true,
            debug_mode: false,
            load_simple: false,
            enable_heuristics: true,
            enable_behavioral: true,
        }
    }
}

/// Metadata returned by an initialized static scan core.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoreData {
    pub engine_version: String,
    pub signature_records: u32,
    pub initialized: bool,
    pub options: CoreInitOptions,
}

impl Default for CoreData {
    fn default() -> Self {
        Self {
            engine_version: env!("CARGO_PKG_VERSION").to_string(),
            signature_records: 0,
            initialized: false,
            options: CoreInitOptions::default(),
        }
    }
}

/// SDK-style scan statistics and metadata.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScanStatistics {
    /// Number of objects scanned (including archive members)
    pub files_scanned: u32,
    /// Number of infected objects discovered
    pub infections_found: u32,
    /// Number of suspicious objects discovered
    pub suspicious_found: u32,
    /// Is this file a container/archive
    pub is_container: bool,
    /// Number of archive members extracted
    pub archive_members: u32,
    /// Scan duration in milliseconds
    pub scan_duration_ms: u64,
    /// Signature database records used
    pub signature_records_used: u32,
}

impl Verdict {
    pub fn label(self) -> &'static str {
        match self {
            Self::Trusted => "TRUSTED",
            Self::Clean => "CLEAN",
            Self::Suspicious => "SUSPICIOUS",
            Self::Pua => "PUA",
            Self::Malware => "MALWARE",
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Hashes {
    pub sha256: String,
    pub md5: String,
    #[serde(default)]
    pub sha1: String,
    #[serde(default)]
    pub crc32: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileTypeInfo {
    pub primary: String,
    pub tags: Vec<String>,
    pub extension: Option<String>,
    pub is_plain_text: bool,
    pub is_binary: bool,
    pub is_pe: bool,
    pub is_pe32: bool,
    pub is_pe64: bool,
    pub is_elf: bool,
    pub is_elf32: bool,
    pub is_elf64: bool,
    pub is_macho: bool,
    pub is_apk: bool,
    pub is_zip: bool,
    pub is_archive: bool,
    pub is_7z: bool,
    pub is_rar: bool,
    pub is_gzip: bool,
    pub is_tar: bool,
    pub is_jar: bool,
    pub is_dex: bool,
    pub is_java_class: bool,
    pub is_pdf: bool,
    pub is_office: bool,
    pub is_microsoft_compound: bool,
    pub is_script: bool,
    pub is_powershell: bool,
    pub is_batch: bool,
    pub is_javascript: bool,
    pub is_vbs: bool,
    pub is_python: bool,
    pub is_broken_executable: bool,
    pub is_broken_apk: bool,
    pub broken_executable_type: Option<String>,
}

impl Default for FileTypeInfo {
    fn default() -> Self {
        Self {
            primary: "unknown".to_string(),
            tags: Vec::new(),
            extension: None,
            is_plain_text: false,
            is_binary: true,
            is_pe: false,
            is_pe32: false,
            is_pe64: false,
            is_elf: false,
            is_elf32: false,
            is_elf64: false,
            is_macho: false,
            is_apk: false,
            is_zip: false,
            is_archive: false,
            is_7z: false,
            is_rar: false,
            is_gzip: false,
            is_tar: false,
            is_jar: false,
            is_dex: false,
            is_java_class: false,
            is_pdf: false,
            is_office: false,
            is_microsoft_compound: false,
            is_script: false,
            is_powershell: false,
            is_batch: false,
            is_javascript: false,
            is_vbs: false,
            is_python: false,
            is_broken_executable: false,
            is_broken_apk: false,
            broken_executable_type: None,
        }
    }
}

impl FileTypeInfo {
    /// `value` is compared through the shared file type normalizer, so a
    /// magic DB name written as-is (`MY_TYPE_ZIP`) matches its `my_type_zip` tag.
    pub fn matches_type(&self, value: &str) -> bool {
        let needle = crate::scanner::filetype::normalize_file_type_alias(value);
        if needle.is_empty() {
            return false;
        }
        if crate::scanner::filetype::normalize_file_type_alias(&self.primary) == needle {
            return true;
        }
        if self
            .tags
            .iter()
            .any(|tag| crate::scanner::filetype::normalize_file_type_alias(tag) == needle)
        {
            return true;
        }
        match needle.as_str() {
            "pe" | "exe" | "dll" | "sys" => self.is_pe,
            "pe32" => self.is_pe32 || (self.is_pe && self.primary.eq_ignore_ascii_case("pe32")),
            "pe64" => self.is_pe64 || (self.is_pe && self.primary.eq_ignore_ascii_case("pe64")),
            "elf" => self.is_elf,
            "elf32" => self.is_elf32,
            "elf64" => self.is_elf64,
            "macho" | "mach_o" => self.is_macho,
            "apk" | "android" => self.is_apk,
            "zip" => self.is_zip,
            "archive" => self.is_archive,
            "7z" => self.is_7z,
            "rar" => self.is_rar,
            "gzip" | "gz" => self.is_gzip,
            "tar" => self.is_tar,
            "jar" => self.is_jar,
            "dex" => self.is_dex,
            "java_class" | "class" => self.is_java_class,
            "text" | "plain" | "plain_text" | "txt" => self.is_plain_text,
            "script" => self.is_script,
            "powershell" | "ps1" => self.is_powershell,
            "batch" | "bat" | "cmd" => self.is_batch,
            "javascript" | "js" => self.is_javascript,
            "vbs" => self.is_vbs,
            "python" | "py" => self.is_python,
            "pdf" => self.is_pdf,
            "office" => self.is_office,
            "ole" | "compound" | "microsoft_compound" => self.is_microsoft_compound,
            "binary" => self.is_binary,
            "unknown" => self.primary == "unknown",
            "broken" => self.is_broken_executable || self.is_broken_apk,
            "broken_executable" => self.is_broken_executable,
            "broken_apk" => self.is_broken_apk,
            _ => false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct PeSectionInfo {
    pub name: String,
    pub virtual_size: u64,
    pub raw_size: u64,
    pub entropy: f64,
    pub characteristics: u32,
    #[serde(default)]
    pub virtual_address: u64,
    #[serde(default)]
    pub raw_offset: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct PeInfo {
    pub arch: String,
    pub is_64: bool,
    pub entry: u64,
    pub image_base: u64,
    pub imports: Vec<String>,
    pub exports: Vec<String>,
    pub dlls: Vec<String>,
    pub suspicious_imports: Vec<String>,
    pub sections: Vec<PeSectionInfo>,
    pub suspicious_sections: Vec<String>,
    pub likely_packed: bool,
    /// Raw value of IMAGE_FILE_HEADER.TimeDateStamp (Unix seconds, little-endian u32).
    /// 0 means the field was absent or the file is not a PE.
    pub time_date_stamp: u32,
    /// Import hash (Mandiant / pefile), lower-case hex; None without imports.
    #[serde(default)]
    pub imphash: Option<String>,
    /// Optional-header data directories as (RVA, size), index = IMAGE_DIRECTORY_ENTRY_*.
    #[serde(default)]
    pub data_directories: Vec<(u32, u32)>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StringHit {
    pub value: String,
    pub offset: usize,
    pub encoding: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecodedString {
    pub method: String,
    pub source: String,
    pub decoded: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnvHit {
    pub name: String,
    pub value: Option<String>,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub rule_id: String,
    pub title: String,
    pub description: String,
    pub severity: Severity,
    pub verdict: Verdict,
    pub confidence: u8,
    pub score: u32,
    pub tags: Vec<String>,
    pub family: Option<String>,
    pub evidence: Vec<String>,
    /// MITRE ATT&CK techniques triggered by this specific finding.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mitre: Vec<MitreTechnique>,
    /// The rule's `references` (report URLs, sample hashes, notes).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub references: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RulePerformance {
    pub rule_id: String,
    pub title: String,
    pub severity: Severity,
    pub verdict: Verdict,
    pub matched: bool,
    pub condition_count: usize,
    pub signature_atom_count: usize,
    pub elapsed_micros: u64,
}

/// SDK-style archive member scan result for nested file scanning.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArchiveMemberResult {
    /// Display name of extracted file
    pub name: String,
    /// Full virtual path within archive hierarchy
    pub path: String,
    /// Scan result code
    pub result_code: ScanResultCode,
    /// Detected threat name if infected
    pub threat_name: Option<String>,
    /// Member file size
    pub size: u64,
    /// Nested depth level
    pub depth: u32,
}

/// SDK-style memory scan context for in-memory buffer scanning.
#[derive(Debug, Clone)]
pub struct MemoryScanContext {
    /// Memory buffer to scan
    pub buffer: Vec<u8>,
    /// Optional identifier for this memory region
    pub identifier: String,
    /// Base address hint (for forensics/debugging)
    pub base_address: Option<u64>,
}

/// Summary of the file a scanned buffer came from: the packed original of an
/// unpacked dump, the archive of an extracted member, the dropper of an
/// extracted payload. Rules compare the child against it with `has_parent`,
/// `parent_feature_gte` / `parent_feature_lte`, `feature_delta_gte` and
/// `new_import_set`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ParentInfo {
    /// Path or label of the parent (output only).
    pub identifier: String,
    pub file_size: u64,
    pub is_pe: bool,
    /// Parent imports as `dll!function`, lowercased.
    pub imports: Vec<String>,
    /// Numeric features of the parent, same names as `feature_gte`.
    pub features: BTreeMap<String, f64>,
    /// Parent ELF imported symbols (`new_elf_import_set`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub elf_imports: Vec<String>,
}

impl ParentInfo {
    /// Build the summary straight from the parent's bytes (PE parse + entropy only:
    /// cheap enough to call before scanning every unpacked dump).
    pub fn from_bytes(identifier: impl Into<String>, bytes: &[u8]) -> Self {
        let mut info = ParentInfo {
            identifier: identifier.into(),
            file_size: bytes.len() as u64,
            ..Default::default()
        };
        info.features.insert(
            "file_entropy_bits_per_byte".into(),
            crate::utils::entropy::byte_entropy(bytes),
        );
        if let Some(pe) = crate::scanner::pe::scan_pe(bytes) {
            info.is_pe = true;
            info.set_pe(&pe);
        } else if let Some(elf) = crate::scanner::elf::parse_elf(bytes) {
            info.set_elf(&elf);
        }
        info
    }

    /// Build the summary from a finished report of the parent.
    pub fn from_report(report: &ScanReport) -> Self {
        let mut info = ParentInfo {
            identifier: report.path.display().to_string(),
            file_size: report.file_size,
            is_pe: report.pe.is_some(),
            ..Default::default()
        };
        for (name, value) in &report.features {
            if let Some(v) = value.as_f64() {
                info.features.insert(name.clone(), v);
            }
        }
        if let Some(pe) = &report.pe {
            info.set_pe(pe);
        }
        if let Some(elf) = &report.elf {
            info.set_elf(elf);
        }
        info
    }

    fn set_elf(&mut self, elf: &crate::scanner::elf::ElfInfo) {
        self.elf_imports = elf.imports.clone();
        self.features
            .insert("elf_import_count".into(), elf.imports.len() as f64);
        self.features
            .insert("elf_export_count".into(), elf.exports.len() as f64);
        self.features
            .insert("elf_section_count".into(), elf.sections.len() as f64);
        self.features.insert(
            "elf_rwx_segment_count".into(),
            elf.rwx_segment_count() as f64,
        );
    }

    fn set_pe(&mut self, pe: &PeInfo) {
        self.imports = pe.imports.iter().map(|i| i.to_ascii_lowercase()).collect();
        self.features
            .insert("pe_import_count".into(), pe.imports.len() as f64);
        self.features
            .insert("pe_export_count".into(), pe.exports.len() as f64);
        self.features
            .insert("pe_section_count".into(), pe.sections.len() as f64);
        self.features.insert(
            "pe_suspicious_import_count".into(),
            pe.suspicious_imports.len() as f64,
        );
    }
}

/// One Windows API call seen while emulating a sample (Unicorn trace mode).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiCall {
    /// Function name as imported / resolved, e.g. `CreateFileW`.
    pub api: String,
    /// Arguments in call order: strings read from emulated memory as text,
    /// everything else as `0x`-hex.
    pub args: Vec<String>,
    /// Value the stub returned.
    pub ret: u64,
}

/// What an emulated sample did, in call order. Filled by the emulator
/// (`hydradragonunicorn` trace mode, run by `openedr_static`); HydraDragonSig only
/// reads it through the `emulated_*` conditions and never runs code itself.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BehaviorTrace {
    /// Every traced call, in order (bounded by the emulator's call budget).
    pub calls: Vec<ApiCall>,
    /// Paths opened for reading / read from.
    #[serde(default)]
    pub files_read: Vec<String>,
    /// Paths created, written, moved to or copied to.
    #[serde(default)]
    pub files_written: Vec<String>,
    /// Hosts, URLs and socket addresses the sample contacted.
    #[serde(default)]
    pub network_targets: Vec<String>,
    /// Command lines it started.
    #[serde(default)]
    pub processes: Vec<String>,
    /// Registry keys / values it opened, read or set.
    #[serde(default)]
    pub registry: Vec<String>,
    /// Values an unpacker recipe found in memory the sample decrypted (C2 hosts and
    /// ports, URLs, install paths): `iocs` in `UNPACK_FORMAT.md`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extracted: Vec<String>,
    /// A budget (calls, instructions, trace size) ended the run early.
    #[serde(default)]
    pub truncated: bool,
}

/// Structure of a Dalvik executable (`classes.dex`), read by the `dex_*` conditions.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DexInfo {
    /// `class_defs_size` from the header.
    pub classes: usize,
    /// `string_ids_size` from the header.
    pub strings: usize,
    /// `method_ids_size` from the header.
    pub methods: usize,
    /// Classes defined in the file, dotted (`com.foo.Bar`); capped.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub class_names: Vec<String>,
    /// Referenced methods as `com.foo.Bar->name`; capped.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub method_names: Vec<String>,
}

/// Android package profile: the APK tree-model feature vector, by name
/// (see `scanner::apk::APK_TREE_FEATURE_NAMES`). The same values are exposed
/// to `feature_gte` / `feature_lte` as `apk_<name>`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ApkInfo {
    pub features: BTreeMap<String, f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    pub path: PathBuf,
    pub scanned_at: DateTime<Utc>,
    pub file_size: u64,
    pub entropy: f64,
    pub hashes: Hashes,
    pub pe: Option<PeInfo>,
    pub file_type: FileTypeInfo,
    pub strings: Vec<StringHit>,
    pub decoded_strings: Vec<DecodedString>,
    pub env_hits: Vec<EnvHit>,
    pub features: BTreeMap<String, serde_json::Value>,
    pub findings: Vec<Finding>,
    pub score: u32,
    pub verdict: Verdict,
    pub confidence: u8,
    pub malware_families: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rule_performance: Vec<RulePerformance>,

    /// SDK-style scan result code.
    #[serde(default)]
    pub result_code: ScanResultCode,

    /// SDK-style scan statistics.
    #[serde(default)]
    pub statistics: ScanStatistics,

    /// SDK-style archive member results for nested scanning.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub archive_members: Vec<ArchiveMemberResult>,

    /// Detected threat name in SDK format (family.variant or signature name)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub threat_name: Option<String>,

    /// MITRE ATT&CK techniques mapped from static analysis findings
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mitre_techniques: Vec<MitreTechnique>,

    /// The file this buffer came from (unpacked dump, extracted member), when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<ParentInfo>,

    /// API calls recorded while the sample was emulated, when the caller ran the
    /// emulator (`ScanOptions::behavior`). The `emulated_*` conditions read it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub behavior: Option<BehaviorTrace>,

    /// DEX structure, when the file is a Dalvik executable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dex: Option<DexInfo>,

    /// APK feature profile, when the file is an Android package.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub apk: Option<ApkInfo>,

    /// CLR metadata, when a rule needed it and the file is a .NET PE.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dotnet: Option<crate::scanner::dotnet::DotNetInfo>,

    /// ELF structure, when a rule needed it and the file is an ELF.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub elf: Option<crate::scanner::elf::ElfInfo>,

    /// Mach-O structure, when a rule needed it and the file is a Mach-O.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub macho: Option<crate::scanner::macho::MachoInfo>,

    /// PDF structure, when a rule needed it and the file is a PDF.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pdf: Option<crate::scanner::pdf::PdfInfo>,

    /// One registry write to judge instead of the live registry (an EDR
    /// event, possibly from another machine). When set, `registry_value`
    /// conditions match this write; when absent they query the local hive.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registry_event: Option<RegistryEvent>,
}

/// A single registry value write, as an EDR saw it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistryEvent {
    /// Key path in any common form: `HKLM\...`, `HKEY_USERS\<sid>\...`,
    /// `\REGISTRY\MACHINE\...`, `\REGISTRY\USER\<sid>\...`, `%hklm%\...`.
    pub key: String,
    /// Value name (empty for the default value).
    pub value: String,
    /// Value data as text: strings as-is, DWORD/QWORD in decimal.
    pub data: String,
}

impl Default for ScanReport {
    /// An empty report. `scanned_at` is stamped with the current time because
    /// `DateTime<Utc>` has no `Default`; every other field is zero-valued.
    fn default() -> Self {
        Self {
            path: PathBuf::new(),
            scanned_at: Utc::now(),
            file_size: 0,
            entropy: 0.0,
            hashes: Hashes::default(),
            pe: None,
            file_type: FileTypeInfo::default(),
            strings: Vec::new(),
            decoded_strings: Vec::new(),
            env_hits: Vec::new(),
            features: BTreeMap::new(),
            findings: Vec::new(),
            score: 0,
            verdict: Verdict::default(),
            confidence: 0,
            malware_families: Vec::new(),
            rule_performance: Vec::new(),
            result_code: ScanResultCode::default(),
            statistics: ScanStatistics::default(),
            archive_members: Vec::new(),
            threat_name: None,
            mitre_techniques: Vec::new(),
            parent: None,
            behavior: None,
            dex: None,
            apk: None,
            dotnet: None,
            elf: None,
            macho: None,
            pdf: None,
            registry_event: None,
        }
    }
}

/// MITRE ATT&CK technique mapped from static analysis
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MitreTechnique {
    /// Technique ID (e.g., "T1055")
    pub id: String,
    /// Technique name (e.g., "Process Injection")
    pub name: String,
    /// Tactic (e.g., "Defense Evasion", "Privilege Escalation")
    pub tactic: String,
    /// Evidence from static analysis that triggered this mapping
    pub evidence: String,
    /// Confidence level (0-100)
    pub confidence: u8,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_type_normalizes_db_names_as_written() {
        let info = FileTypeInfo {
            tags: vec!["my_type_zip".to_string()],
            ..FileTypeInfo::default()
        };
        assert!(info.matches_type("MY_TYPE_ZIP"));
        assert!(info.matches_type("my-type-zip"));
        assert!(!info.matches_type("MY_TYPE_PDF"));
    }
}
