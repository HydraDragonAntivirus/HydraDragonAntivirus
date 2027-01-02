use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Instant;
use sha2::{Sha256, Digest as Sha256Digest};

use crate::apk;
use crate::clam::ClamScanner;
use crate::diagnostics;
use crate::ml::filetype;
use crate::hayabusa_scanner::{HayabusaEventMatch, HayabusaScanner};
use crate::hosts::{self, HostsCheckReport, HostsRestoreReport};
use crate::ml::scanner::MlScanner;
use crate::pe_strings;
use crate::ptm_registry::PuaRegistryMatcher;
use crate::report::{
    DetectionItem, ExtractedObject, MemoryScanReport, RegistryCheckReport, RegistryContentCheckReport, ScanObject,
    SignerDetails, StaticScanReport,
};
use crate::signers::{verify_authenticode, BinaryFuse32Filter, SignerDb};
use crate::string_rules::PeStringRules;
use crate::yara::YaraScanner;

/// APK tree-model decision threshold. Tuned to 0.85 for 0% FPR (FP=0, TN=421) on benign APKs.
pub const APK_TREE_THRESHOLD: f32 = 0.85;

/// Validation threshold for the 185-column PE model (target FPR 0.1%).
pub const PE_TREE_THRESHOLD: f32 = 0.997_651_16;

/// JS tree-model decision threshold. Set to 0.90 (Malicious cutoff) to eliminate
/// false positives in the 0.75-0.84 suspicious range on minified/bundled JS files.
pub const JS_TREE_THRESHOLD: f32 = 0.90;

// Thresholds in use (f32 bits): the defaults above until configured.
static PE_THRESHOLD_BITS: AtomicU32 = AtomicU32::new(0);
static JS_THRESHOLD_BITS: AtomicU32 = AtomicU32::new(0);
static APK_THRESHOLD_BITS: AtomicU32 = AtomicU32::new(0);

/// Lowest and highest threshold `set_ml_thresholds` accepts.
pub const ML_THRESHOLD_RANGE: (f32, f32) = (0.50, 0.9999);

fn env_threshold(keys: &[&str], default: f32) -> f32 {
    for &k in keys {
        if let Ok(v) = std::env::var(k) {
            if let Ok(f) = v.parse::<f32>() {
                return f.clamp(ML_THRESHOLD_RANGE.0, ML_THRESHOLD_RANGE.1);
            }
        }
    }
    default
}

/// ML thresholds in use: a file whose probability is at least this is flagged.
pub fn pe_tree_threshold() -> f32 {
    let bits = PE_THRESHOLD_BITS.load(Ordering::Relaxed);
    if bits == 0 {
        env_threshold(&["PE_THRESHOLD", "PE_ML_THRESHOLD", "ML_THRESHOLD"], PE_TREE_THRESHOLD)
    } else {
        f32::from_bits(bits)
    }
}

pub fn js_tree_threshold() -> f32 {
    let bits = JS_THRESHOLD_BITS.load(Ordering::Relaxed);
    if bits == 0 {
        env_threshold(&["JS_TREE_THRESHOLD", "JS_ML_THRESHOLD", "ML_THRESHOLD"], JS_TREE_THRESHOLD)
    } else {
        f32::from_bits(bits)
    }
}

pub fn apk_tree_threshold() -> f32 {
    let bits = APK_THRESHOLD_BITS.load(Ordering::Relaxed);
    if bits == 0 {
        env_threshold(&["APK_TREE_THRESHOLD", "APK_ML_THRESHOLD", "ML_THRESHOLD"], APK_TREE_THRESHOLD)
    } else {
        f32::from_bits(bits)
    }
}

/// Set the PE ML cutoff. `None` restores the default.
pub fn set_pe_threshold(v: Option<f32>) -> f32 {
    let bits = v.filter(|x| x.is_finite())
        .map(|x| x.clamp(ML_THRESHOLD_RANGE.0, ML_THRESHOLD_RANGE.1).to_bits())
        .unwrap_or(0);
    PE_THRESHOLD_BITS.store(bits, Ordering::Relaxed);
    pe_tree_threshold()
}

/// Sets the JS / APK ML thresholds for every scan (None = default).
pub fn set_ml_thresholds(js: Option<f32>, apk: Option<f32>) -> (f32, f32) {
    let put = |cell: &AtomicU32, v: Option<f32>, default: f32| {
        let v = v.filter(|x| x.is_finite()).unwrap_or(default).clamp(ML_THRESHOLD_RANGE.0, ML_THRESHOLD_RANGE.1);
        cell.store(v.to_bits(), Ordering::Relaxed);
    };
    put(&JS_THRESHOLD_BITS, js, JS_TREE_THRESHOLD);
    put(&APK_THRESHOLD_BITS, apk, APK_TREE_THRESHOLD);
    (js_tree_threshold(), apk_tree_threshold())
}

/// One signature match explained for the analyst view (`StaticEngine::explain_matches`).
#[derive(Debug, Clone, serde::Serialize)]
pub struct MatchExplain {
    /// "ClamAV", "YARA", "HydraSig", "ML" (the server adds "Analyst").
    pub engine: &'static str,
    pub rule: String,
    /// ClamAV signature type (`Extended`, `Logical`, ...), "YARA-X rule", or the
    /// HydraDragonSig rule title.
    pub kind: String,
    /// The score this match alone gives (0.85+ = Malicious, 0.60 = PUA).
    pub score: f32,
    /// Database / rule file and 1-based line, when known.
    pub source: Option<String>,
    pub line: Option<usize>,
    /// The signature text itself, when known.
    pub definition: Option<String>,
    /// Where it matched when not the file's raw bytes (archive member, PDF stream,
    /// data URI) and the ClamAV view (`Raw`, `HtmlNormalized`, `JavaScript`, ...).
    pub object_path: Option<String>,
    pub view: Option<String>,
    /// YARA: matched pattern identifiers; HydraDragonSig: evidence lines.
    pub evidence: Vec<String>,
    /// File byte ranges `[start, end)` that matched.
    pub ranges: Vec<(usize, usize)>,
}

/// Score from which a single detection makes a file Malicious (the verdict cut-off).
pub const MALICIOUS_SCORE: f32 = 0.85;

/// Score of a ClamAV `PUA.*` signature, a YARA-X `PUA_*` rule or a PUA signer (potentially unwanted: adware, bundlers,
/// packers, hack tools). Between the Suspicious (0.50) and Malicious (0.85) cut-offs,
/// so a PUA hit alone gives Suspicious / PUA; another malicious layer still wins.
pub const CLAM_PUA_SCORE: f32 = 0.60;

/// YARA-X score of an indicator / heuristic rule (`SUSP_…`, `INDICATOR_SUSPICIOUS_…`,
/// or metadata saying suspicious): the Suspicious cut-off.
const YARA_SUSPICIOUS_SCORE: f32 = 0.50;

/// Archive members whose unpacked payload is scanned as an object of its own (the first
/// ones that can unpack, in archive order). The payload's scan emulates it again, so this
/// bounds a malicious archive of thousands of packed programs.
const MAX_MEMBER_PAYLOADS: usize = 8;
const MAX_OBJECT_THREADS: usize = 8;

/// One archive member scanned by `scan_member`.
struct MemberScan {
    object: ExtractedObject,
    /// Behavior-rule hits on the member's emulation trace (named `Archive:<member>:Emulation:...`).
    emulated: Vec<DetectionItem>,
    /// The member's unpacked payloads, each scanned as an object of its own: the
    /// image an unpacking stub produced, or the assemblies a Fody/Costura bundler
    /// carves out.
    payloads: Vec<ExtractedObject>,
}
const OBJECT_THREAD_STACK: usize = 32 * 1024 * 1024;

/// YARA-X hit score by the rule's class (`yara::rule_class`: name parts and metadata):
/// 0.95 for malware, `CLAM_PUA_SCORE` for potentially unwanted rules (dual-use tools,
/// adware, vulnerable drivers such as the LOLDrivers rules) and `YARA_SUSPICIOUS_SCORE`
/// for indicator rules, so those give PUA / Suspicious instead of Malicious.
fn yara_score(name: &str) -> f32 {
    match crate::yara::rule_class(name) {
        crate::yara::RuleClass::Pua => CLAM_PUA_SCORE,
        crate::yara::RuleClass::Suspicious => YARA_SUSPICIOUS_SCORE,
        crate::yara::RuleClass::Malware => 0.95,
    }
}

/// ClamAV hit score: 1.0 for malware, `CLAM_PUA_SCORE` for `PUA.` signatures.
fn clam_score(name: &str) -> f32 {
    if name.get(..4).is_some_and(|p| p.eq_ignore_ascii_case("PUA.")) {
        CLAM_PUA_SCORE
    } else {
        1.0
    }
}

/// Canonical EICAR SHA-256 (standard test file). Web had a typo variant;
/// both are accepted, plus a prefix check so any EICAR build flags.
/// `ScanObject::origin_type` of a script's deobfuscated form (`scan_deobfuscated_js`).
const DEOBFUSCATED_JS: &str = "DeobfuscatedJS";

const EICAR_SHA256: &str = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";
const EICAR_SHA256_WEB_VARIANT: &str =
    "275a021bbfb6489e7341ac665a24224100c9e6029d5b2b6150d9933f3a9d541";
const EICAR_PREFIX: &[u8] =
    b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

pub struct StaticEngine {
    clam: ClamScanner,
    yara: YaraScanner,
    ml: MlScanner,
    signers: SignerDb,
    pua_registry: PuaRegistryMatcher,
    /// Hayabusa (Sigma) is only used by the EVTX / live-event-log scans, i.e. the
    /// scheduled scan - never by the per-file scan. It was built in init(), so
    /// every service start paid for loading the whole Sigma rule set even though
    /// nothing would use it for hours. Built on first use instead.
    hayabusa_dir: PathBuf,
    /// Analyst Sigma rule directories, parsed together with `hayabusa_dir`
    /// (same config and levels) when the scanner is first built.
    hayabusa_extra_dirs: Vec<PathBuf>,
    hayabusa: std::sync::OnceLock<HayabusaScanner>,
    string_rules: PeStringRules,
    /// PUM (Potentially Unwanted Modification) rules
    /// (`pum_registry_rules.yaml`), evaluated only against one reported
    /// registry write via `check_registry_content` - see the loader's comment
    /// for why this is not `string_rules`.
    registry_content_rules: PeStringRules,
    /// Tranco 1M domain/IP whitelist (`.xf`). Gates the embedded-URL layer so a
    /// benign link sitting inside a document never becomes a finding.
    url_whitelist: Option<BinaryFuse32Filter>,
    /// Compiled CIDR whitelist/blacklist tables (`src/cidr_*.bin`, byte-identical
    /// copies of the `openedr_web` tables). The IP half of the same gate.
    cidr_engine: crate::cidr::CidrEngine,
    /// Phishing / malware / abuse ... domain and IP blocklists (`xorfilter_rules/
    /// <list>.xf`, BinaryFuse32 only), asked for hosts that are not whitelisted.
    domain_intel: crate::domain_intel::DomainIntel,
    pub url_engine: crate::url_rules::UrlThreatEngine,
}

impl StaticEngine {
    /// ClamAV file type (`CL_TYPE_*`) of `data`, by content only.
    pub fn clamav_file_type(&self, data: &[u8]) -> Option<String> {
        self.clam.file_type(data)
    }

    /// Initialize the static engine using a root directory containing rule subfolders:
    /// - `database/` for ClamAV
    /// - `yara_rules/` for YARA (.yar, .yara, .yrc)
    /// - `models/` for ML models (pe_trees.bin, js_trees.bin, url_trees.bin, apk_trees.bin)
    /// - `signer_rules/` for trusted_signers.yaml, etc.
    /// - `xorfilter_rules/` for benign_sha256.xf (signer+hash benign whitelist)
    ///   and url_whitelist.xf (Tranco 1M domain/IP whitelist for URLs)
    /// - `url_rules/` for url_threat_rules.yaml (loaded, never embedded)
    /// - `hydradragonsig_rules/` for hydradragonsig string-rule YAML (in-scan HydraSig layer)
    /// - `ptm.local.src` or `ptm/` for PUA registry patterns
    pub fn init(base_dir: &Path) -> Self {
        let base = base_dir.to_path_buf();
        diagnostics::log("init-start", &format!("base={}", base.display()));

        // Per-step timing. The whole of init() runs behind a OnceLock, so the
        // first caller of the engine - and every other caller queued behind it -
        // pays for all of it. On a 2-core VM this was measured at ~72s, which
        // is the whole startup stall, so it matters which of these steps is
        // responsible. Logged one line per step to openedr_static_engine.log
        // under the "init-step" event.
        macro_rules! timed {
            ($name:literal, $e:expr) => {{
                let t0 = std::time::Instant::now();
                let v = crate::memtrack::measure($name, crate::memtrack::Kind::Load, 0, || $e);
                diagnostics::log(
                    "init-step",
                    &format!("{}={}ms", $name, t0.elapsed().as_millis()),
                );
                v
            }};
        }

        let database_dir = base.join("database");
        let rules_dir = if base.join("yara_rules").is_dir() {
            base.join("yara_rules")
        } else {
            base.join("rules")
        };
        let models_dir = base.join("models");
        let registry_rules_path = if base.join("registry_rules").is_dir() {
            base.join("registry_rules")
        } else if base.join("registry_rules.yaml").is_file() {
            base.join("registry_rules.yaml")
        } else if base.join("registry_rules.yml").is_file() {
            base.join("registry_rules.yml")
        } else if base.join("yara_rules").join("registry_rules").is_dir() {
            base.join("yara_rules").join("registry_rules")
        } else if base.join("rules").join("registry_rules").is_dir() {
            base.join("rules").join("registry_rules")
        } else if base.join("ptm.local.src").is_file() {
            base.join("ptm.local.src")
        } else {
            base.join("yara_rules").join("registry_rules.yaml")
        };

        let hayabusa_dir = if base.join("hayabusa_rules").is_dir() {
            base.join("hayabusa_rules")
        } else if base.join("rules").join("hayabusa").is_dir() {
            base.join("rules").join("hayabusa")
        } else {
            base.join("hayabusa_rules")
        };
        // URL threat rules are data, not code. Two accepted layouts, same as the
        // other rule sets: `url_rules/<file>` first, then `rules/<file>`.
        // A path that exists in neither is still returned so the loader reports
        // it as absent instead of silently skipping the log line.
        let url_rules_file = crate::url_rules::URL_RULES_FILE;
        let url_rules_candidates = [
            base.join(crate::url_rules::URL_RULES_DIR).join(url_rules_file),
            base.join("rules").join(url_rules_file),
        ];
        let url_rules_path = url_rules_candidates
            .iter()
            .find(|p| p.is_file())
            .cloned()
            .unwrap_or_else(|| url_rules_candidates[0].clone());
        let signers_dir = if base.join("signer_rules").is_dir() {
            base.join("signer_rules")
        } else if base.join("OpenMalwareScannerPortable").join("signer_rules").is_dir() {
            base.join("OpenMalwareScannerPortable").join("signer_rules")
        } else if base.join("..").join("OpenMalwareScannerPortable").join("signer_rules").is_dir() {
            base.join("..").join("OpenMalwareScannerPortable").join("signer_rules")
        } else {
            base.join("signer_rules")
        };
        let xf_dir = if base.join("xorfilter_rules").is_dir() {
            base.join("xorfilter_rules")
        } else if base.join("OpenMalwareScannerPortable").join("xorfilter_rules").is_dir() {
            base.join("OpenMalwareScannerPortable").join("xorfilter_rules")
        } else if base.join("..").join("OpenMalwareScannerPortable").join("xorfilter_rules").is_dir() {
            base.join("..").join("OpenMalwareScannerPortable").join("xorfilter_rules")
        } else {
            base.join("xorfilter_rules")
        };

        // These loads are independent of each other and each of them is
        // slow enough to dominate: measured at ~72s in total on a 2-core VM,
        // which is the entire startup stall, because init() sits behind a
        // OnceLock and every caller queues behind it. Loading them sequentially
        // means the wall time is the SUM of the steps; on separate threads it
        // becomes the SLOWEST one. Scoped threads so the path borrows stay tied
        // to this function and nothing has to be 'static or leaked.
        //
        // Hayabusa is deliberately NOT here: see the `hayabusa` field. It is a
        // scheduled-scan component, so paying for it on every boot only slowed
        // startup down.
        let t_scope = std::time::Instant::now();
        let mut string_rules = PeStringRules::default();
        // PUM (Potentially Unwanted Modification) rules
        // (`pum_registry_rules.yaml`, hydradragonsig `registry_value`
        // conditions). Deliberately their OWN PeStringRules store, never merged
        // into `string_rules`: every file scan evaluates `string_rules`, and a
        // `registry_value` condition there would query this machine's hive once
        // per file and flag every file while a PUM is present. This store is
        // evaluated only against one reported write (`check_registry_content`).
        let mut registry_content_rules = PeStringRules::default();
        // URL threat rules load on this thread: the document is ~7 KB of YAML,
        // so there is nothing to parallelise, and it has to be finished before
        // the engine is handed out.
        let url_engine = timed!("url_threat_rules", {
            let mut e = crate::url_rules::UrlThreatEngine::new();
            match e.load_from_file(&url_rules_path) {
                Ok(count) => diagnostics::log(
                    "init-step",
                    &format!(
                        "url_threat_rules=loaded ({} rules, {} unwhitelisted)",
                        count,
                        e.unwhitelisted_count()
                    ),
                ),
                Err(err) => diagnostics::log(
                    "init-step",
                    &format!("url_threat_rules=absent ({err}); URL layer falls back to ML only"),
                ),
            }
            e
        });
        let cidr_dir = base.join("cidr_rules");

        let (clam, yara, ml, signers, pua_registry, url_whitelist, cidr_engine, domain_intel) = std::thread::scope(|s| {
            let h_clam = s.spawn(|| timed!("clam", ClamScanner::new(&database_dir)));
            let h_yara = s.spawn(|| timed!("yara", YaraScanner::new(&rules_dir)));
            let h_ml = s.spawn(|| timed!("ml_models", MlScanner::new(&models_dir)));
            let h_signers = s.spawn(|| {
                timed!("signer_rules", {
                    let mut db = SignerDb::load_from_dir(&signers_dir);
                    let benign_path = xf_dir.join(crate::signers::BENIGN_XF);
                    if db.load_benign_whitelist(&benign_path) {
                        diagnostics::log(
                            "init-step",
                            "benign_whitelist=loaded (signer+sha256 keys)",
                        );
                    } else {
                        diagnostics::log("init-step", "benign_whitelist=absent");
                    }
                    db
                })
            });
            let h_pua = s.spawn(|| timed!("registry_rules", PuaRegistryMatcher::load(&registry_rules_path)));

            // Tranco 1M domain/IP whitelist. Read on its own thread because it
            // is a ~12 MB `.xf` sitting in the page cache — deserialising it
            // inline would serialise a step that is otherwise parallel.
            let h_url_wl = s.spawn(|| {
                timed!("url_whitelist", {
                    let p = xf_dir.join(crate::signers::URL_WHITELIST_XF);
                    match std::fs::read(&p) {
                        Ok(bytes) => {
                            let filter = BinaryFuse32Filter::load(&bytes);
                            diagnostics::log(
                                "init-step",
                                &format!(
                                    "url_whitelist={}",
                                    match &filter {
                                        Ok(f) => format!("loaded ({} keys)", f.len()),
                                        Err(e) => e.clone(),
                                    }
                                ),
                            );
                            filter.ok()
                        }
                        Err(_) => {
                            diagnostics::log("init-step", "url_whitelist=absent");
                            None
                        }
                    }
                })
            });

            let h_intel = s.spawn(|| {
                timed!("domain_intel", {
                    let (intel, line) = crate::domain_intel::DomainIntel::load_from_dir(&xf_dir);
                    diagnostics::log("init-step", &format!("domain_intel={line}"));
                    intel
                })
            });

            let h_cidr = s.spawn(|| {
                timed!("cidr_tables", {
                    let engine = crate::cidr::CidrEngine::load_from_dir(&cidr_dir);
                    diagnostics::log(
                        "init-step",
                        &format!(
                            "cidr_tables=loaded (v4_wl={}, v4_bl={}, v6_wl={}, v6_bl={})",
                            engine.whitelist_v4.count(),
                            engine.blacklist_v4.count(),
                            engine.whitelist_v6.count(),
                            engine.blacklist_v6.count(),
                        ),
                    );
                    engine
                })
            });

            // HydraSig string rules (web parity): hydradragonsig RuleSet evaluated
            // in-scan with FileType tags (PE/APK gating lives in rule data).
            // Runs on this thread while the others load.
            timed!("hydradragonsig_rules", {
                // Unpacker / config-extractor recipes: the `unpack:` keys of these
                // rules, plus `unpack_rules/*.yaml` (UNPACK_FORMAT.md) below.
                let mut unpack_rules = hydradragonemu::unpacker::plan::UnpackRules::default();
                for dir in [
                    base.join("hydradragonsig_rules"),
                    base.join("rules").join("hydradragonsig"),
                    base.join("yara_rules").join("hydradragonsig_rules"),
                ] {
                    if dir.is_dir() {
                        if let Ok(entries) = std::fs::read_dir(&dir) {
                            for entry in entries.flatten() {
                                let p = entry.path();
                                // Disinfection definitions live in the same folder (hydradragonemu).
                                let is_disinfect = p.file_name().is_some_and(|n| {
                                    n.to_string_lossy().eq_ignore_ascii_case(hydradragonemu::DISINFECT_RULES_FILE)
                                });
                                // PUM registry-content rules go to their own store (see
                                // `registry_content_rules` above), never into `string_rules`.
                                let is_pum_registry = p.file_name().is_some_and(|n| {
                                    n.to_string_lossy().eq_ignore_ascii_case("pum_registry_rules.yaml")
                                });
                                if p.is_file()
                                    && is_pum_registry
                                    && p.extension()
                                        .and_then(|e| e.to_str())
                                        .map_or(false, |e| e.eq_ignore_ascii_case("yaml") || e.eq_ignore_ascii_case("yml"))
                                {
                                    if let Ok(text) = std::fs::read_to_string(&p) {
                                        let n = registry_content_rules.load_yaml(&text);
                                        diagnostics::log(
                                            "pum-registry-rules",
                                            &format!("{}: {} rule(s)", p.display(), n.max(0)),
                                        );
                                    }
                                    continue;
                                }
                                if p.is_file()
                                    && !is_disinfect
                                    && !is_pum_registry
                                    && p.extension()
                                        .and_then(|e| e.to_str())
                                        .map_or(false, |e| e.eq_ignore_ascii_case("yaml") || e.eq_ignore_ascii_case("yml"))
                                {
                                    if let Ok(text) = std::fs::read_to_string(&p) {
                                        let _ = string_rules.load_yaml(&text);
                                        match hydradragonemu::unpacker::plan::UnpackRules::from_sig_yaml_str(&text)
                                            .and_then(|r| unpack_rules.extend(r))
                                        {
                                            Ok(()) => {}
                                            Err(e) => diagnostics::log("hydrasig-unpack", &format!("{}: {e}", p.display())),
                                        }
                                    }
                                }
                            }
                        }
                        // False-positive ignore lists (`*.ign2` / `*.ign`, ClamAV format:
                        // one rule id per line, `#` comments): those rules are dropped.
                        let ignored = crate::string_rules::read_ignore_lists(&dir);
                        if !ignored.is_empty() {
                            let n = string_rules.ignore(&ignored);
                            diagnostics::log("hydrasig-ignore", &format!("{} id(s) listed, {} rule(s) dropped", ignored.len(), n));
                        }
                        // Domain/URL lists (uBO filter lists, hosts files, `domain:CATEGORY`)
                        // for `domain_blocklist` conditions without a `db` field.
                        let manifest = dir.join("domain_lists").join("domain_lists.txt");
                        if manifest.is_file() {
                            match hydradragonsig::rules::set_global_domain_db_manifest(&manifest) {
                                Ok((entries, stats, rejected)) => diagnostics::log(
                                    "hydrasig-domain-lists",
                                    &format!(
                                        "{} entries ({} blocks, {} exceptions, {} ignored, {} rejected){}",
                                        entries,
                                        stats.blocks,
                                        stats.exceptions,
                                        stats.ignored,
                                        stats.rejected,
                                        rejected.first().map(|l| format!("; first rejected: {l}")).unwrap_or_default()
                                    ),
                                ),
                                Err(err) => diagnostics::log("hydrasig-domain-lists", &format!("{err:#}")),
                            }
                        }
                    }
                }
                // Unpacker signature files in their own format.
                let unpack_dir = base.join("unpack_rules");
                if let Ok(entries) = std::fs::read_dir(&unpack_dir) {
                    for p in entries.flatten().map(|e| e.path()) {
                        let is_yaml = p.extension().and_then(|e| e.to_str()).is_some_and(|e| e.eq_ignore_ascii_case("yaml") || e.eq_ignore_ascii_case("yml"));
                        if p.is_file() && is_yaml {
                            if let Err(e) = hydradragonemu::unpacker::plan::UnpackRules::from_file(&p).and_then(|r| unpack_rules.extend(r)) {
                                diagnostics::log("unpack-rules", &e);
                            }
                        }
                    }
                }
                if !unpack_rules.is_empty() {
                    diagnostics::log("unpack-rules", &format!("{} unpacker recipe(s)", unpack_rules.len()));
                }
                // Always replaced, so a reload drops recipes whose rules were removed.
                hydradragonemu::unpacker::plan::UnpackRules::install(unpack_rules);
            });

            (
                h_clam.join().expect("clam loader panicked"),
                h_yara.join().expect("yara loader panicked"),
                h_ml.join().expect("ml loader panicked"),
                h_signers.join().expect("signer loader panicked"),
                h_pua.join().expect("registry rule loader panicked"),
                h_url_wl.join().expect("url whitelist loader panicked"),
                h_cidr.join().expect("cidr loader panicked"),
                h_intel.join().expect("domain intel loader panicked"),
            )
        });
        diagnostics::log(
            "init-step",
            &format!("init_total_parallel={}ms", t_scope.elapsed().as_millis()),
        );

        // The URL model is used by URL scanning only (`scan_url`), never on links
        // found inside files. Say once at init when it is missing.
        if !ml.url_loaded() {
            diagnostics::log(
                "capability-disabled",
                "URL ML: models/url_trees.bin missing or unparseable; \
                 URL scanning falls back to rules and lists only",
            );
        }

        diagnostics::log(
            "engine-status",
            &format!(
                "base={}; clam_dir_exists={}; clam_loaded={}; yara_dir={}; yara_loaded={}; yara_rule_bundles={}; models_dir={}; pe_model_file={}; pe_loaded={}; js_model_file={}; js_loaded={}; url_model_file={}; url_loaded={}; apk_model_file={}; apk_loaded={}; signer_dir={}; signer_counts={}/{}/{}; benign_whitelist={}; url_whitelist_file={}; url_whitelist_loaded={}; registry_rules={}; registry_patterns={}; string_rules={}; hayabusa_dir={}; hayabusa_loaded={}; url_rules_file={}; url_rules={}; url_unwhitelisted_hosts={}; cidr_dir={}; cidr_counts={}/{}/{}/{}",
                base.display(),
                database_dir.is_dir(),
                clam.is_loaded(),
                rules_dir.display(),
                yara.is_loaded(),
                yara.rule_count(),
                models_dir.display(),
                models_dir.join("pe_trees.bin").is_file(),
                ml.pe_loaded(),
                models_dir.join("js_trees.bin").is_file(),
                ml.js_loaded(),
                models_dir.join("url_trees.bin").is_file(),
                ml.url_loaded(),
                models_dir.join("apk_trees.bin").is_file(),
                ml.apk_loaded(),
                signers_dir.display(),
                signers.pattern_counts().0,
                signers.pattern_counts().1,
                signers.pattern_counts().2,
                signers.benign_loaded(),
                xf_dir.join(crate::signers::URL_WHITELIST_XF).is_file(),
                url_whitelist.is_some(),
                registry_rules_path.display(),
                pua_registry.pattern_count(),
                string_rules.pattern_count(),
                hayabusa_dir.display(),
                "deferred",
                url_rules_path.display(),
                url_engine.rule_count(),
                url_engine.unwhitelisted_count(),
                cidr_dir.display(),
                cidr_engine.whitelist_v4.count(),
                cidr_engine.blacklist_v4.count(),
                cidr_engine.whitelist_v6.count(),
                cidr_engine.blacklist_v6.count(),
            ),
        );

        Self {
            clam,
            yara,
            ml,
            signers,
            pua_registry,
            hayabusa_dir,
            hayabusa_extra_dirs: Vec::new(),
            hayabusa: std::sync::OnceLock::new(),
            string_rules,
            registry_content_rules,
            url_whitelist,
            cidr_engine,
            domain_intel,
            url_engine,
        }
    }

    /// Tree-model readiness (web parity: kind 3 = APK).
    pub fn apk_ml_loaded(&self) -> bool {
        self.ml.apk_loaded()
    }

    /// Signer-rule checks — single authority for trusted/malicious/PUA vendor
    /// YAMLs (`signer_rules/`). Backs the `openedr_static_is_*_signer` FFI
    /// consumed by owlyshield_predict (no duplicate YAML parsing there).
    pub fn is_trusted_signer(&self, signer: &str) -> bool {
        self.signers.is_trusted(signer)
    }

    pub fn is_malicious_signer(&self, signer: &str) -> bool {
        self.signers.is_malicious(signer)
    }

    pub fn is_pua_signer(&self, signer: &str) -> bool {
        self.signers.is_pua(signer)
    }

    /// SHA-256 benign-whitelist hit. See `SignerDb::is_benign`.
    pub fn is_benign(&self, sha256_hex: &str) -> bool {
        self.signers.is_benign(sha256_hex)
    }

    /// True when the SHA-256 whitelist `.xf` was loaded at init.
    pub fn benign_whitelist_loaded(&self) -> bool {
        self.signers.benign_loaded()
    }

    /// Install a signer+hash whitelist `.xf` from bytes (web parity:
    /// `web_load_benign_whitelist`).
    pub fn load_benign_whitelist(&mut self, data: &[u8]) -> bool {
        self.signers.set_benign_whitelist(data)
    }

/// True when the URL/domain/IP whitelist `.xf` was loaded at init.
    pub fn url_whitelist_loaded(&self) -> bool {
        self.url_whitelist.is_some()
    }

    /// Install the Tranco 1M URL/domain/IP whitelist from bytes (web parity:
    /// `web_load_url_whitelist`).
    pub fn load_url_whitelist(&mut self, data: &[u8]) -> bool {
        match BinaryFuse32Filter::from_bytes(data) {
            Some(f) => {
                self.url_whitelist = Some(f);
                true
            }
            None => false,
        }
    }

    /// Whether `host` is covered by the benign signatures. Returns
    /// `(is_whitelisted, is_blacklisted)`.
    ///
    /// Direct port of `openedr_web::engine::check_whitelist_blacklist`, using the
    /// same data: the CIDR whitelist/blacklist tables (`src/cidr_*.bin`,
    /// byte-identical copies of the web ones) and the Tranco 1M `.xf` filter
    /// (`xorfilter_rules/url_whitelist.xf`). Order matters and is preserved —
    /// blacklist wins over whitelist, and CIDR is consulted before the filter:
    ///
    /// 1. CIDR blacklist.
    /// 2. CIDR whitelist (only when not blacklisted).
    /// 3. `.xf` filter on the host, then on each parent domain.
    ///
    /// Step 3 is skipped when the host is in the `unwhitelist_subdomains`
    /// *include* list from `url_threat_rules.yaml` — that is how
    /// `raw.githubusercontent.com` and friends stay scannable.
    ///
    /// With no `.xf` loaded, step 3 answers `false` for everything: an install
    /// without the filter gets ML rather than a blanket pass.
    pub fn check_whitelist_blacklist(&self, host: &str) -> (bool, bool) {
        let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
        if host.is_empty() {
            return (false, false);
        }

        // 1. CIDR blacklist (IPv4 & IPv6).
        if self.cidr_engine.is_blacklisted(&host) {
            return (false, true);
        }
        // 2. CIDR whitelist, unless blacklisted above.
        if self.cidr_engine.is_whitelisted(&host) {
            return (true, false);
        }
        // 3. Tranco 1M `.xf`, unless the host is explicitly unwhitelisted.
        if let Some(filter) = self.url_whitelist.as_ref() {
            if !self.url_engine.is_unwhitelisted(&host) {
                if filter.contains(&host) {
                    return (true, false);
                }
                let parts: Vec<&str> = host.split('.').collect();
                // 1..len-1 walks the parent domains but stops short of the bare
                // TLD — a `.com` entry would whitelist the whole internet.
                for i in 1..parts.len().saturating_sub(1) {
                    if filter.contains(&parts[i..].join(".")) {
                        return (true, false);
                    }
                }
            }
        }
        (false, false)
    }

    /// Runtime model load from bytes: kind 1=JS, 2=URL, 3=APK, 4=master, 5=PE inner, 6=PE shell.
    pub fn load_model(&mut self, kind: u32, data: &[u8]) -> bool {
        self.ml.load_model_bytes(kind, data)
    }

    /// Load one compiled YARA `.yrc` bundle (web parity).
    pub fn load_yara(&mut self, data: &[u8]) -> bool {
        self.yara.load_yrc(data)
    }

    /// Compile one YARA source document (web parity).
    pub fn add_yara_source(&mut self, src: &str) -> bool {
        self.yara.add_source(src)
    }

    /// Load hydradragonsig string-rule YAML (web parity). Returns rule count or -1.
    pub fn set_string_rules(&mut self, yaml: &str) -> i32 {
        self.string_rules.load_yaml(yaml)
    }

    /// Replace the PUA registry patterns with one registry-rule YAML document
    /// (`RegistryRuleFile` or a plain pattern list). Returns the pattern count,
    /// or -1 when the document is neither. This used to forward to
    /// `set_string_rules`, which loaded registry YAML as string rules and left
    /// the registry matcher untouched.
    pub fn set_registry_rules(&mut self, yaml: &str) -> i32 {
        match PuaRegistryMatcher::from_yaml_str(yaml) {
            Some(m) => {
                let n = m.pattern_count();
                self.pua_registry = m;
                i32::try_from(n).unwrap_or(i32::MAX)
            }
            None => -1,
        }
    }

    /// Add analyst signer rules (see `signers::validate_signer_rules_yaml`) to
    /// the loaded `signer_rules/` corpus. Call after `init` and before the
    /// engine is shared. Returns the rule count.
    pub fn add_signer_rules_yaml(&mut self, src: &str) -> Result<usize, String> {
        self.signers.add_rules_yaml(src)
    }

    /// Append analyst registry rules (see
    /// `ptm_registry::validate_registry_rules_yaml`) to the PUA registry
    /// matcher. Returns the number of patterns added.
    pub fn add_registry_rules_yaml(&mut self, src: &str) -> Result<usize, String> {
        self.pua_registry.add_rules_yaml(src)
    }

    /// `(title, description)` of the first detailed registry rule matching
    /// `path`. `None` when nothing matches or only flat-list patterns do -
    /// those carry no rule metadata. Complements `check_registry`, whose
    /// report shape stays as it is.
    pub fn registry_match_detail(&self, path: &str) -> Option<(String, String)> {
        self.pua_registry
            .match_detail(path)
            .map(|m| (m.title.clone(), m.description.clone()))
    }

    /// Merge analyst URL rules (see `url_rules::validate_url_rules_yaml`) into
    /// the loaded rule set: existing ids are replaced, new ones appended, the
    /// shipped rules stay. Returns the document's rule count.
    pub fn add_url_rules_yaml(&mut self, src: &str) -> Result<usize, String> {
        self.url_engine.merge_yaml(src)
    }

    /// Register an extra directory of Sigma/Hayabusa `.yml` rules, parsed with
    /// the shipped ones (same config and levels) when the scanner is built.
    pub fn add_hayabusa_rules_dir(&mut self, dir: PathBuf) {
        if !self.hayabusa_extra_dirs.contains(&dir) {
            self.hayabusa_extra_dirs.push(dir);
        }
        // `&mut self` proves no scan holds the scanner: drop a scanner built
        // without this directory so the next scan picks it up.
        self.hayabusa.take();
    }

    /// The Hayabusa scanner, built on first use.
    ///
    /// Only the scheduled EVTX scan reaches this, so the Sigma rules are loaded
    /// when that scan runs rather than on every service start. If two callers
    /// race here, OnceLock lets one of them wait - which is fine, because by then
    /// they are both inside the scheduled scan anyway.
    fn hayabusa(&self) -> &HayabusaScanner {
        self.hayabusa
            .get_or_init(|| HayabusaScanner::new_with_extra(&self.hayabusa_dir, &self.hayabusa_extra_dirs))
    }

    /// Scan a Windows EVTX log file for threat events using Hayabusa rules.
    pub fn scan_evtx(&self, path: &Path) -> Vec<HayabusaEventMatch> {
        self.hayabusa().scan_evtx_file(path)
    }

    /// Scan live Windows system event logs (C:\Windows\System32\Winevt\Logs\) using Hayabusa rules.
    pub fn scan_system_events(&self) -> Vec<HayabusaEventMatch> {
        self.hayabusa().scan_system_events()
    }

    /// Scan a file on disk. Evaluates WinTrust signature, ClamAV, YARA, and PE/JS ML.
    /// If 0 KB or unreachable (permission denied, locked, absent), directly skips.
    pub fn scan_file(&self, path: &Path) -> StaticScanReport {
        self.scan_file_as(path, None)
    }

    /// `scan_file` of a local copy of another machine's file (a cloud upload in
    /// the server's work folder): `client_path` is that file's real path on the
    /// client, used as the target name so path-scoped hydradragonsig rules
    /// (`file_path`, e.g. the hosts-file PUM rule) see it. It is only a name:
    /// every read still goes to `path`.
    pub fn scan_file_as(&self, path: &Path, client_path: Option<&str>) -> StaticScanReport {
        let t0 = Instant::now();
        let target_str = match client_path.map(str::trim).filter(|p| !p.is_empty()) {
            Some(p) => p.to_string(),
            None => Self::local_target_name(path),
        };

        // 1. Unreachable check: path absent or not a regular file -> directly skip
        if !path.exists() || !path.is_file() {
            return StaticScanReport {
                target: target_str,
                file_size: 0,
                sha256: String::new(),
                verdict: "Skipped".to_string(),
                max_threat_score: 0.0,
                detections: Vec::new(),
                signer_info: None,
                pua_registry_matches: Vec::new(),
                extracted_objects: Vec::new(),
                scan_time_ms: t0.elapsed().as_millis() as u64,
            };
        }

        // 2. Size <= 12 bytes check via metadata -> directly skip before reading (smallest viable virus is 13B)
        if let Ok(meta) = path.metadata() {
            if meta.len() <= 12 {
                return StaticScanReport {
                    target: target_str,
                    file_size: meta.len(),
                    sha256: String::new(),
                    verdict: "Skipped".to_string(),
                    max_threat_score: 0.0,
                    detections: Vec::new(),
                    signer_info: None,
                    pua_registry_matches: Vec::new(),
                    extracted_objects: Vec::new(),
                    scan_time_ms: t0.elapsed().as_millis() as u64,
                };
            }
        }

        // 3. Read attempt: if unreachable, permission denied, locked -> directly skip
        let data = match std::fs::read(path) {
            Ok(d) => d,
            Err(_) => {
                return StaticScanReport {
                    target: target_str,
                    file_size: 0,
                    sha256: String::new(),
                    verdict: "Skipped".to_string(),
                    max_threat_score: 0.0,
                    detections: Vec::new(),
                    signer_info: None,
                    pua_registry_matches: Vec::new(),
                    extracted_objects: Vec::new(),
                    scan_time_ms: t0.elapsed().as_millis() as u64,
                };
            }
        };

        // 4. 0 KB check on read bytes -> directly skip
        if data.is_empty() {
            return StaticScanReport {
                target: target_str,
                file_size: 0,
                sha256: String::new(),
                verdict: "Skipped".to_string(),
                max_threat_score: 0.0,
                detections: Vec::new(),
                signer_info: None,
                pua_registry_matches: Vec::new(),
                extracted_objects: Vec::new(),
                scan_time_ms: t0.elapsed().as_millis() as u64,
            };
        }

        self.scan_bytes_internal(&data, &target_str, Some(path), t0)
    }

    /// Canonical local path of `path` without the `\\?\` prefix (falls back to
    /// the path as given when it cannot be canonicalized).
    fn local_target_name(path: &Path) -> String {
        match std::fs::canonicalize(path) {
            Ok(p) => {
                let s = p.to_string_lossy().to_string();
                if let Some(stripped) = s.strip_prefix(r"\\?\") {
                    stripped.to_string()
                } else {
                    s
                }
            }
            Err(_) => path.display().to_string(),
        }
    }

    /// Scan raw in-memory bytes with optional filename for extension matching.
    pub fn scan_bytes(&self, data: &[u8], file_name: &str) -> StaticScanReport {
        let t0 = Instant::now();
        self.scan_bytes_internal(data, file_name, None, t0)
    }

    /// Scan a live process' committed readable memory (Windows only).
    /// Read-only snapshots via ReadProcessMemory; nothing is executed.
    /// Each region runs ClamAV + YARA (+ PE expert for MZ-start regions).
    /// No hydradragonemu recursion, no signer checks. `max_mb` caps total bytes
    /// read (0 = default 256 MiB).
    pub fn scan_pid(&self, pid: u32, max_mb: u64) -> MemoryScanReport {
        let t0 = Instant::now();
        let mut report = MemoryScanReport {
            pid,
            regions_scanned: 0,
            bytes_scanned: 0,
            verdict: "Unknown".to_string(),
            max_threat_score: 0.0,
            detections: Vec::new(),
            scan_time_ms: 0,
        };
        #[cfg(target_os = "windows")]
        self.scan_pid_windows(pid, max_mb, &mut report);
        #[cfg(not(target_os = "windows"))]
        {
            let _ = (pid, max_mb);
            report.verdict = "Error".to_string();
            report.detections.push(DetectionItem {
                layer: "IO".to_string(),
                name: "Memory scan requires Windows".to_string(),
                score: None,
                details: None,
            });
        }
        if report.verdict != "Error" {
            report.verdict = if report.max_threat_score >= 0.85 {
                "Malicious"
            } else if report.max_threat_score >= 0.50 || !report.detections.is_empty() {
                "Suspicious"
            } else {
                "Unknown"
            }
            .to_string();
        }
        report.scan_time_ms = t0.elapsed().as_millis() as u64;
        report
    }

    #[cfg(target_os = "windows")]
    fn scan_pid_windows(&self, pid: u32, max_mb: u64, report: &mut MemoryScanReport) {
        use windows::Win32::Foundation::{CloseHandle, HANDLE};
        use windows::Win32::System::Diagnostics::Debug::ReadProcessMemory;
        use windows::Win32::System::Memory::{
            MEM_COMMIT, MEMORY_BASIC_INFORMATION, PAGE_EXECUTE_READ,
            PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY, PAGE_GUARD,
            PAGE_NOACCESS, PAGE_READONLY, PAGE_READWRITE, PAGE_WRITECOPY,
            VirtualQueryEx,
        };
        use windows::Win32::System::Threading::{
            OpenProcess, PROCESS_QUERY_INFORMATION, PROCESS_VM_READ,
        };

        const DEFAULT_BUDGET_MB: u64 = 256;
        const PER_REGION_CAP: usize = 32 << 20;
        const READ_CHUNK: usize = 1 << 20;

        let mut budget = if max_mb == 0 {
            DEFAULT_BUDGET_MB << 20
        } else {
            max_mb.min(4096) << 20
        };

        let handle: HANDLE = unsafe {
            match OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, false, pid) {
                Ok(h) => h,
                Err(_) => {
                    report.verdict = "Error".to_string();
                    report.detections.push(DetectionItem {
                        layer: "IO".to_string(),
                        name: "OpenProcess failed (access denied or no such process)".to_string(),
                        score: None,
                        details: None,
                    });
                    return;
                }
            }
        };

        let mut addr: usize = 0;
        loop {
            if budget == 0 {
                break;
            }
            let mut mbi: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
            let ret = unsafe {
                VirtualQueryEx(
                    handle,
                    Some(addr as *const std::ffi::c_void),
                    &mut mbi,
                    std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
                )
            };
            if ret == 0 {
                break;
            }
            let base = mbi.BaseAddress as usize;
            let end = match base.checked_add(mbi.RegionSize) {
                Some(e) => e,
                None => break,
            };
            addr = if end <= addr { break } else { end };
            if mbi.State != MEM_COMMIT {
                continue;
            }
            if mbi.Protect == PAGE_NOACCESS {
                continue;
            }
            // PAGE_GUARD is a modifier flag, not a standalone protection.
            if (mbi.Protect.0 & PAGE_GUARD.0) != 0 {
                continue;
            }
            let readable = matches!(
                mbi.Protect,
                PAGE_READONLY
                    | PAGE_READWRITE
                    | PAGE_WRITECOPY
                    | PAGE_EXECUTE_READ
                    | PAGE_EXECUTE_READWRITE
                    | PAGE_EXECUTE_WRITECOPY
            );
            if !readable {
                continue;
            }
            let take = mbi.RegionSize.min(PER_REGION_CAP).min(budget as usize);
            if take < 4096 {
                continue;
            }
            let mut buf = Vec::with_capacity(take.min(READ_CHUNK));
            let mut read_total = 0usize;
            while read_total < take {
                let step = (take - read_total).min(READ_CHUNK);
                let off = base + read_total;
                let mut chunk = vec![0u8; step];
                let mut got: usize = 0;
                let ok = unsafe {
                    ReadProcessMemory(
                        handle,
                        off as *const std::ffi::c_void,
                        chunk.as_mut_ptr() as *mut std::ffi::c_void,
                        step,
                        Some(&mut got),
                    )
                };
                if ok.is_err() || got == 0 {
                    break;
                }
                chunk.truncate(got);
                buf.extend_from_slice(&chunk);
                read_total += got;
                if got < step {
                    break;
                }
            }
            if buf.is_empty() {
                continue;
            }
            budget -= buf.len().min(budget as usize) as u64;
            report.regions_scanned += 1;
            report.bytes_scanned += buf.len() as u64;
            let tag = format!("pid:{pid}:0x{base:x}");

            for m in self.clam.scan_bytes(&buf, &tag) {
                let score = clam_score(&m.name);
                report.detections.push(DetectionItem {
                    layer: "Memory_ClamAV".to_string(),
                    name: format!("Memory:{}", m.name),
                    score: Some(score),
                    details: Some(format!("ClamAV hit in process memory ({tag})")),
                });
                report.max_threat_score = report.max_threat_score.max(score);
            }
            for y_name in self.yara.scan_bytes(&buf) {
                let score = yara_score(&y_name);
                report.detections.push(DetectionItem {
                    layer: "Memory_YARA".to_string(),
                    name: format!("Memory:{y_name}"),
                    score: Some(score),
                    details: Some(format!("YARA hit in process memory ({tag})")),
                });
                report.max_threat_score = report.max_threat_score.max(score);
            }
            if buf.starts_with(b"MZ") && pefile_rs::PE::parse(&buf).is_ok() {
                let predicted = self.ml.predict_pe(&buf);
                // No unpack step follows here: drop the emulation the model cached.
                crate::ml::pe_combined::forget_emulation();
                if let Some(prob) = predicted {
                    if prob >= pe_tree_threshold() {
                        report.detections.push(DetectionItem {
                            layer: "Memory_ML".to_string(),
                            name: "Memory.PE.HighConfidence".to_string(),
                            score: Some(prob),
                            details: Some(format!(
                                "MZ region malware probability: {:.2}% ({tag})",
                                prob * 100.0
                            )),
                        });
                        report.max_threat_score = report.max_threat_score.max(prob);
                    }
                }
            }
        }
        unsafe {
            let _ = CloseHandle(handle);
        }
    }

    /// Byte ranges in `data` of the signatures that alone make a file Malicious -
    /// ClamAV and YARA-X without `PUA` ones, HydraDragonSig with a score >= 85 - as
    /// `(engine, rule, start, end)`, at most `limit`. PUA and low-score heuristics are
    /// left out: they give Suspicious at most, and zeroing what they matched (an API
    /// name, a common string) breaks files without removing anything malicious. For
    /// in-place disinfection only: the same engines as `scan_bytes_core` on the
    /// top-level file, no extraction.
    pub fn match_ranges(&self, data: &[u8], name: &str, limit: usize) -> Vec<(&'static str, String, usize, usize)> {
        let mut out: Vec<(&'static str, String, usize, usize)> = Vec::new();
        if data.is_empty() || limit == 0 {
            return out;
        }
        for (rule, s, e) in self.clam.match_ranges(data, name, limit) {
            if clam_score(&rule) >= MALICIOUS_SCORE {
                out.push(("ClamAV", rule, s, e));
            }
        }
        let yara_slice: &[u8] = if data.len() > 32 * 1024 * 1024 { &data[..32 * 1024 * 1024] } else { data };
        for (rule, s, e) in self.yara.match_ranges(yara_slice, limit.saturating_sub(out.len())) {
            if yara_score(&rule) >= MALICIOUS_SCORE {
                out.push(("YARA", rule, s, e));
            }
        }
        let is_pe = data.starts_with(b"MZ") && pefile_rs::PE::parse(data).is_ok();
        let strings = pe_strings::extract_strings(pe_strings::decompile_slice(data));
        let sha256_hex = {
            let mut hasher = Sha256::new();
            hasher.update(data);
            hex::encode(hasher.finalize())
        };
        for hit in self.string_rules.scan_bytes(data, name, &sha256_hex, &strings, is_pe, false, 10, None) {
            if hit.score < 85 {
                continue;
            }
            let left = limit.saturating_sub(out.len());
            if left == 0 {
                break;
            }
            for (s, e) in crate::string_rules::evidence_ranges(data, &hit.evidence, left) {
                out.push(("HydraSig", hit.rule.clone(), s, e));
            }
        }
        out
    }

    /// Why a file is detected, for the analyst view: every ClamAV (PUA included,
    /// extracted members and normalized views too), YARA-X and HydraDragonSig match of
    /// `data` with its score, signature source and definition where known, evidence,
    /// and the file byte ranges it matched (at most `max_ranges` per match). Read-only,
    /// nothing is cached or kept.
    pub fn explain_matches(&self, data: &[u8], name: &str, max_ranges: usize) -> Vec<MatchExplain> {
        let mut out = Vec::new();
        if data.is_empty() {
            return out;
        }
        for c in self.clam.explain(data, name, max_ranges) {
            out.push(MatchExplain {
                engine: "ClamAV",
                score: clam_score(&c.name),
                rule: c.name,
                kind: c.kind,
                source: Some(c.source),
                line: Some(c.line),
                definition: c.definition,
                object_path: Some(c.object_path),
                view: Some(c.view),
                evidence: Vec::new(),
                ranges: c.ranges,
            });
        }
        let yara_slice: &[u8] = if data.len() > 32 * 1024 * 1024 { &data[..32 * 1024 * 1024] } else { data };
        for (rule, patterns, ranges) in self.yara.explain(yara_slice, max_ranges) {
            out.push(MatchExplain {
                engine: "YARA",
                score: yara_score(&rule),
                rule,
                kind: "YARA-X rule".to_string(),
                source: None,
                line: None,
                definition: None,
                object_path: None,
                view: None,
                evidence: patterns,
                ranges,
            });
        }
        let is_pe = data.starts_with(b"MZ") && pefile_rs::PE::parse(data).is_ok();
        let strings = pe_strings::extract_strings(pe_strings::decompile_slice(data));
        let sha256_hex = {
            let mut hasher = Sha256::new();
            hasher.update(data);
            hex::encode(hasher.finalize())
        };
        for hit in self.string_rules.scan_bytes(data, name, &sha256_hex, &strings, is_pe, false, 10, None) {
            let ranges = crate::string_rules::evidence_ranges(data, &hit.evidence, max_ranges);
            out.push(MatchExplain {
                engine: "HydraSig",
                score: hit.score as f32 / 100.0,
                kind: hit.title.clone(),
                rule: hit.rule,
                source: None,
                line: None,
                definition: None,
                object_path: None,
                view: None,
                evidence: hit.evidence,
                ranges,
            });
        }
        // ML: probability and the features that moved the score, when the model
        // flagged the file (same thresholds as the scan).
        let mut string_breakdown: Option<crate::ml::pe_string_ml::PeStringBreakdown> = None;
        let ml = if is_pe {
            let kind = format!("PE tree ensemble ({} features)", self.ml.pe_feature_count());
            let explained = self.ml.explain_pe(data);
            string_breakdown = crate::ml::pe_combined::pe_inner_string_breakdown(data);
            crate::ml::pe_combined::forget_emulation();
            explained.map(|e| (e, "MalwareNet.PE.HighConfidence", pe_tree_threshold(), kind))
        } else if is_js_content(data) {
            if let Ok(src) = std::str::from_utf8(data) {
                string_breakdown = crate::ml::js_features::js_deobfuscated_string_breakdown(src);
            }
            std::str::from_utf8(data).ok().and_then(|src| self.ml.explain_js(src)).map(|e| {
                (
                    e,
                    "MalwareNet.JS.HighConfidence",
                    js_tree_threshold(),
                    format!("JavaScript tree ensemble ({} AST/lexical/deob features)", crate::ml::features::JsFeatureVector::LEN),
                )
            })
        } else if apk::is_apk(data, name) {
            string_breakdown = apk::apk_deobfuscated_string_breakdown(data);
            apk::apk_tree_features(data)
                .and_then(|feats| self.ml.explain_apk(&feats))
                .map(|e| {
                    (
                        e,
                        "MalwareNet.APK.HighConfidence",
                        apk_tree_threshold(),
                        format!("APK tree ensemble ({} DEX/ELF/manifest features)", apk::APK_TREE_FEATURE_COUNT),
                    )
                })
        } else {
            None
        };
        if let Some((e, rule, threshold, kind)) = ml {
            // "Scan with engine" (this analyst view only, never the normal scan): the PE / JS / APK
            // model's result is listed whether or not it flagged the file. Below the
            // threshold it is an informational entry: the probability, the features that
            // pushed towards malware and, when there are any, the strings it read.
            let flagged = e.probability >= threshold;
            let rule = if flagged {
                rule
            } else if is_pe {
                "ML.PE.BelowThreshold"
            } else if is_js_content(data) {
                "ML.JS.BelowThreshold"
            } else {
                "ML.APK.BelowThreshold"
            };
            let mut m = ml_explain(rule, &kind, threshold, &e);
            if !flagged {
                m.kind = format!(
                    "{} · {:.2}% malware (below the {:.2}% threshold, not a detection)",
                    kind,
                    e.probability * 100.0,
                    threshold * 100.0
                );
            }
            if let Some(b) = &string_breakdown {
                let k = if is_pe { "PE" } else if is_js_content(data) { "JS" } else { "APK" };
                append_string_breakdown(&mut m, b, k);
            }
            out.push(m);
        } else if is_pe {
            if let Some(b) = &string_breakdown {
                let mut m = MatchExplain {
                    engine: "HydraDragonML",
                    score: 0.85,
                    rule: "ML.PE.StringsInfo".to_string(),
                    kind: "PE inner/decompiled strings (analyst view)".to_string(),
                    source: None,
                    line: None,
                    definition: None,
                    object_path: None,
                    view: None,
                    evidence: Vec::new(),
                    ranges: Vec::new(),
                };
                append_string_breakdown(&mut m, b, "PE");
                out.push(m);
            }
        } else if is_js_content(data) {
            if let Some(b) = &string_breakdown {
                let mut m = MatchExplain {
                    engine: "HydraDragonML",
                    score: 0.85,
                    rule: "ML.JS.StringsInfo".to_string(),
                    kind: "JavaScript deobfuscated strings (analyst view)".to_string(),
                    source: None,
                    line: None,
                    definition: None,
                    object_path: None,
                    view: None,
                    evidence: Vec::new(),
                    ranges: Vec::new(),
                };
                append_string_breakdown(&mut m, b, "JS");
                out.push(m);
            }
        } else if apk::is_apk(data, name) {
            if let Some(b) = &string_breakdown {
                let mut m = MatchExplain {
                    engine: "HydraDragonML",
                    score: 0.85,
                    rule: "ML.APK.StringsInfo".to_string(),
                    kind: "APK DEX/ELF decompressed strings (analyst view)".to_string(),
                    source: None,
                    line: None,
                    definition: None,
                    object_path: None,
                    view: None,
                    evidence: Vec::new(),
                    ranges: Vec::new(),
                };
                append_string_breakdown(&mut m, b, "APK");
                out.push(m);
            }
        }
        out
    }

    /// Global multi-engine evaluation over any in-memory byte slice.
    /// Evaluates ClamAV, YARA-X, HydraDragonSig (strings + PE imports/exports),
    /// and ML models uniformly, with automatic origin-prefix tagging.
    fn scan_bytes_core(
        &self,
        bytes: &[u8],
        name: &str,
        origin_prefix: &str,
        layer_prefix: &str,
        detections: &mut Vec<DetectionItem>,
        max_score: &mut f32,
        parent: Option<&hydradragonsig::models::ParentInfo>,
        behavior: Option<&hydradragonsig::models::BehaviorTrace>,
        sha256_hex: &str,
    ) {
        if bytes.len() <= 12 {
            return;
        }

        let is_pe = bytes.starts_with(b"MZ") && pefile_rs::PE::parse(bytes).is_ok();
        let is_js = is_js_content(bytes);

        // 1. ClamAV
        for m in self.clam.scan_bytes_direct(bytes, name) {
            let score = clam_score(&m.name);
            let det_name = if origin_prefix.is_empty() {
                m.name
            } else {
                format!("{}{}", origin_prefix, m.name)
            };
            detections.push(DetectionItem {
                layer: format!("{}ClamAV", layer_prefix),
                name: det_name,
                score: Some(score),
                details: Some(format!("matched view {:?}", m.view)),
            });
            *max_score = max_score.max(score);
        }

        // 2. YARA-X
        let yara_slice: &[u8] = if bytes.len() > 32 * 1024 * 1024 {
            &bytes[..32 * 1024 * 1024]
        } else {
            bytes
        };
        for ym in self.yara.scan_bytes(yara_slice) {
            let score = yara_score(&ym);
            let det_name = if origin_prefix.is_empty() {
                ym
            } else {
                format!("{}{}", origin_prefix, ym)
            };
            detections.push(DetectionItem {
                layer: format!("{}YARA", layer_prefix),
                name: det_name,
                score: Some(score),
                details: None,
            });
            *max_score = max_score.max(score);
        }

        // ML scores before HydraDragonSig: its rules can read them (`ml_*` features), and
        // step 4 reuses them instead of running the models a second time. The emulation
        // predict_pe runs stays cached: `scan_object` reuses it for the member's behavior
        // rules and unpacked payload, then drops it.
        let pe_prob = if is_pe { self.ml.predict_pe(bytes) } else { None };
        let js_prob = if !is_pe && is_js {
            std::str::from_utf8(bytes).ok().and_then(|s| self.ml.predict_js(s))
        } else {
            None
        };

        // 3. HydraDragonSig (strings + PE imports/exports/sections + behavior trace)
        let strings = pe_strings::extract_strings(pe_strings::decompile_slice(bytes));
        // ML results for the rules (hydradragonsig FORMAT.md section 9), only when a loaded
        // rule reads one (URL ML is reserved for VirusKovAlyzer only).
        let ml_results: Vec<(String, f64)> = if self.string_rules.wants_ml() {
            let p = hydradragonsig::report::ML_FEATURE_PREFIX;
            let mut v = Vec::new();
            if let Some(prob) = pe_prob {
                v.push((format!("{p}pe_probability"), prob as f64));
            }
            if let Some(prob) = js_prob {
                v.push((format!("{p}js_probability"), prob as f64));
            }
            v
        } else {
            Vec::new()
        };
        // `sha256_hex` is the caller's hash of these same bytes (it was
        // hashed a second time here for every extracted object).
        for hit in self.string_rules.scan_bytes_with_behavior(
            bytes,
            name,
            sha256_hex,
            &strings,
            is_pe,
            false,
            10,
            parent,
            behavior,
            &ml_results,
        ) {
            let rule_name = if hit.rule.is_empty() {
                "HydraSig.Match".to_string()
            } else {
                hit.rule.clone()
            };
            let det_name = if origin_prefix.is_empty() {
                rule_name
            } else {
                format!("{}{}", origin_prefix, rule_name)
            };
            let mut details = hit.title.clone();
            if let Some(ev) = hit.evidence.first() {
                details.push_str(" | ");
                details.push_str(&ev.chars().take(120).collect::<String>());
            }
            let score = hit.score as f32 / 100.0;
            detections.push(DetectionItem {
                layer: format!("{}HydraSig", layer_prefix),
                name: det_name,
                score: Some(score),
                details: Some(details),
            });
            *max_score = max_score.max(score);
        }

        // 4. ML (PE / JS), scored above
        if is_pe {
            if let Some(prob) = pe_prob {
                if prob >= pe_tree_threshold() {
                    let det_name = if origin_prefix.is_empty() {
                        "MalwareNet.PE.HighConfidence".to_string()
                    } else {
                        format!("{}MalwareNet.PE.HighConfidence", origin_prefix)
                    };
                    detections.push(DetectionItem {
                        layer: format!("{}PE_ML", layer_prefix),
                        name: det_name,
                        score: Some(prob),
                        details: Some(format!("PE malware probability: {:.2}%", prob * 100.0)),
                    });
                    *max_score = max_score.max(prob);
                }
            }
        } else if let Some(prob) = js_prob {
            if prob >= js_tree_threshold() {
                let det_name = if origin_prefix.is_empty() {
                    "MalwareNet.JS.HighConfidence".to_string()
                } else {
                    format!("{}MalwareNet.JS.HighConfidence", origin_prefix)
                };
                detections.push(DetectionItem {
                    layer: format!("{}JS_ML", layer_prefix),
                    name: det_name,
                    score: Some(prob),
                    details: Some(format!("JS malware probability: {:.2}%", prob * 100.0)),
                });
                *max_score = max_score.max(prob);
            }
        }

    }

    /// Scan a first-class extracted object (archive member, emulated unpacked PE, overlay, or stripped buffer).
    /// Runs all detection engines (ClamAV, YARA-X, HydraDragonSig, ML and PE heuristics)
    /// on the in-memory bytes and returns an isolated `ExtractedObject`.
    fn scan_parallel<T: Send>(&self, count: usize, work: impl Fn(usize) -> T + Sync) -> Vec<T> {
        // Helpers come from the process-wide budget: with every core already busy
        // (the other engine workers) the objects are scanned on this thread; extra
        // threads would only queue for a core. The calling thread only waits, so its
        // own slot is one of the threads.
        let helpers = hydradragonclamav::cpu_budget::helpers(MAX_OBJECT_THREADS.min(count).saturating_sub(1));
        let threads = 1 + helpers.count();
        if threads <= 1 {
            return (0..count).map(&work).collect();
        }
        let next = std::sync::atomic::AtomicUsize::new(0);
        let slots: Vec<std::sync::Mutex<Option<T>>> =
            (0..count).map(|_| std::sync::Mutex::new(None)).collect();
        // The workers' stage times belong to the scan that started them.
        let ctx = crate::memtrack::scan_context();
        crate::memtrack::parallel_section(|| std::thread::scope(|scope| {
            for _ in 0..threads {
                let ctx = ctx.clone();
                let _ = std::thread::Builder::new()
                    .stack_size(OBJECT_THREAD_STACK)
                    .spawn_scoped(scope, || crate::memtrack::in_scan_context(ctx, || loop {
                        let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        if i >= count {
                            break;
                        }
                        let result = work(i);
                        if let Ok(mut slot) = slots[i].lock() {
                            *slot = Some(result);
                        }
                    }));
            }
        }));
        slots
            .into_iter()
            .enumerate()
            .map(|(i, slot)| {
                slot.into_inner()
                    .ok()
                    .flatten()
                    .unwrap_or_else(|| work(i))
            })
            .collect()
    }

    pub fn scan_object(&self, object: &ScanObject) -> ExtractedObject {
        self.scan_member(object, false).object
    }

    /// `scan_object`, plus for a PE archive member what its emulation shows: the
    /// behavior rules on its API trace, and (`scan_payload`) its unpacked payload scanned
    /// as an object of its own. The emulation is the one the PE model just ran on this
    /// thread (`pe_combined::emulate` caches it), so a member is emulated once, not once
    /// for the model and again for the trace.
    fn scan_member(&self, object: &ScanObject, scan_payload: bool) -> MemberScan {
        let _t = crate::memtrack::stage("scan:object");
        let mut member = MemberScan { object: self.scan_object_bytes(object), emulated: Vec::new(), payloads: Vec::new() };
        let bytes = &object.bytes;
        if object.origin_type == "ArchiveMember"
            && !member.object.sha256.is_empty()
            && bytes.starts_with(b"MZ")
            && (crate::ml::pe_combined::should_unpack(bytes)
                || hydradragonemu::unpacker::costura::is_costura(bytes))
        {
            let _t = crate::memtrack::stage("scan:member_unpack");
            if let Some(emu) = crate::ml::pe_combined::emulate(bytes) {
                if !emu.trace.calls.is_empty() {
                    let strings = pe_strings::extract_strings(pe_strings::decompile_slice(bytes));
                    for hit in self.string_rules.scan_emulated(bytes, &object.name, &member.object.sha256, &strings, true, 10, &emu.trace) {
                        let name = if hit.rule.is_empty() { "HydraSig.EmulatedMatch".to_string() } else { hit.rule.clone() };
                        let mut details = hit.title.clone();
                        if let Some(ev) = hit.evidence.first() {
                            details.push_str(" | ");
                            details.push_str(&ev.chars().take(120).collect::<String>());
                        }
                        member.emulated.push(DetectionItem {
                            layer: "Archive_Emulation_Trace_HydraSig".to_string(),
                            name: format!("Archive:{}:Emulation:{}", object.name, name),
                            score: Some(hit.score as f32 / 100.0),
                            details: Some(details),
                        });
                    }
                }
                let dump = emu.dump.clone().filter(|d| scan_payload && emu.unpacked && d.len() > 12 && d.as_slice() != bytes.as_slice());
                let costura = if scan_payload { emu.members.clone() } else { Vec::new() };
                drop(emu);
                crate::ml::pe_combined::forget_emulation();
                if let Some(dump) = dump {
                    let payload = ScanObject::new(
                        format!("{}.unpacked.bin", object.name),
                        format!("{} -> [hydradragonemu:Unpacked]", object.path),
                        dump,
                        object.depth + 1,
                        "UnpackedPE",
                    )
                    .with_parent(object.name.clone(), bytes);
                    member.payloads.push(self.scan_object(&payload));
                }
                // Fody/Costura: the bundled assemblies carved statically.
                for m in costura.iter().filter(|m| m.data.len() > 12) {
                    let payload = ScanObject::new(
                        format!("{}.costura.{}", object.name, m.name),
                        format!("{} -> [hydradragonemu:Costura] {}", object.path, m.name),
                        m.data.clone(),
                        object.depth + 1,
                        "CosturaMember",
                    )
                    .with_parent(object.name.clone(), bytes);
                    member.payloads.push(self.scan_object(&payload));
                }
            }
        }
        crate::ml::pe_combined::forget_emulation();
        member
    }

    fn scan_object_bytes(&self, object: &ScanObject) -> ExtractedObject {
        if object.bytes.len() <= 12 {
            return ExtractedObject {
                name: object.name.clone(),
                path: object.path.clone(),
                size: object.bytes.len() as u64,
                sha256: String::new(),
                origin_type: object.origin_type.clone(),
                depth: object.depth,
                verdict: "Clean".to_string(),
                max_threat_score: 0.0,
                detections: Vec::new(),
            };
        }
        let mut obj_detections = Vec::new();
        let mut obj_max_score = 0.0f32;

        let sha256 = {
            let _t = crate::memtrack::stage("scan:sha256");
            let mut hasher = Sha256::new();
            hasher.update(&object.bytes);
            hex::encode(hasher.finalize())
        };

        // A known-benign hash (NSRL / Tranco whitelist) is clean, as the same bytes are
        // when scanned as a file of their own (`scan_bytes_internal` 0.2). Installers carry
        // hundreds of such runtime DLLs; each was scanned and emulated in full.
        if self.is_benign(&sha256) {
            return ExtractedObject {
                name: object.name.clone(),
                path: object.path.clone(),
                size: object.bytes.len() as u64,
                sha256,
                origin_type: object.origin_type.clone(),
                depth: object.depth,
                verdict: "Clean".to_string(),
                max_threat_score: 0.0,
                detections: Vec::new(),
            };
        }

        // Multi-engine evaluation on object bytes
        self.scan_bytes_core(
            &object.bytes,
            &object.name,
            "",
            "",
            &mut obj_detections,
            &mut obj_max_score,
            object.parent.as_ref(),
            None,
            &sha256,
        );
        // A member that is itself an installer: the PE model extracted it.
        crate::ml::pe_combined::forget_extraction();

        // A script inside an archive (or other object) is also scanned deobfuscated; not
        // the deobfuscated object itself again.
        if object.origin_type != DEOBFUSCATED_JS {
            if let Some(deob) = self.scan_deobfuscated_js(&object.bytes, &object.name, object.depth + 1) {
                merge_deobfuscated(&deob, &mut obj_detections, &mut obj_max_score);
            }
        }

        let verdict = if obj_max_score >= 0.85 {
            "Malicious"
        } else if obj_max_score >= 0.50 || !obj_detections.is_empty() {
            "Suspicious"
        } else {
            "Clean"
        };

        ExtractedObject {
            name: object.name.clone(),
            path: object.path.clone(),
            size: object.bytes.len() as u64,
            sha256,
            depth: object.depth,
            origin_type: object.origin_type.clone(),
            verdict: verdict.to_string(),
            max_threat_score: obj_max_score,
            detections: obj_detections,
        }
    }

    /// The deobfuscated form of a script (`js_features::deobfuscated`: P.A.C.K.E.R.,
    /// folded strings, decoded `atob` / `fromCharCode`, ...), scanned as an object of its
    /// own so signatures see the code the obfuscation hid. `None` when `bytes` is not
    /// JavaScript or nothing was undone.
    fn scan_deobfuscated_js(&self, bytes: &[u8], name: &str, depth: u32) -> Option<ExtractedObject> {
        if !is_js_content(bytes) {
            return None;
        }
        let code = crate::ml::js_features::deobfuscated(std::str::from_utf8(bytes).ok()?)?;
        let obj = ScanObject::new(
            format!("{name}.deobfuscated.js"),
            format!("{name} -> [JS:Deobfuscated]"),
            code.as_bytes().to_vec(),
            depth,
            DEOBFUSCATED_JS,
        )
        .with_parent(name, bytes);
        Some(self.scan_object(&obj))
    }

    fn scan_bytes_internal(
        &self,
        data: &[u8],
        target_name: &str,
        disk_path: Option<&Path>,
        start_time: Instant,
    ) -> StaticScanReport {
        // Size <= 12 bytes: directly skip (no executable malware is <= 12 bytes; smallest viable virus is 13B)
        if data.len() <= 12 {
            return StaticScanReport {
                target: target_name.to_string(),
                file_size: data.len() as u64,
                sha256: String::new(),
                verdict: "Skipped".to_string(),
                max_threat_score: 0.0,
                detections: Vec::new(),
                signer_info: None,
                pua_registry_matches: Vec::new(),
                extracted_objects: Vec::new(),
                scan_time_ms: start_time.elapsed().as_millis() as u64,
            };
        }

        let file_size = data.len() as u64;

        let sha256_hex = {
            let _t = crate::memtrack::stage("scan:sha256");
            let mut sha256_hasher = Sha256::new();
            sha256_hasher.update(data);
            hex::encode(sha256_hasher.finalize())
        };

        let mut detections = Vec::new();
        let mut max_score: f32 = 0.0;
        let mut extracted_objects: Vec<ExtractedObject> = Vec::new();

        // File-type gate FIRST: unclassifiable content is not scanned at
        // all — verdict Unknown, straight out. No signer/YARA/ClamAV/ML/hydradragonemu
        // work is spent on it. The report is kept because the embedded-URL
        // layer below needs to know whether the format compresses its payload;
        // `detect` is not cheap on a large file (it can parse a PE header), so
        // it is called once per scan rather than twice.
        let file_type = { let _t = crate::memtrack::stage("scan:filetype"); filetype::detect(data) };
        if file_type.is_unknown {
            return StaticScanReport {
                target: target_name.to_string(),
                file_size,
                sha256: sha256_hex,
                verdict: "Unknown".to_string(),
                max_threat_score: 0.0,
                detections: Vec::new(),
                signer_info: None,
                pua_registry_matches: Vec::new(),
                extracted_objects: Vec::new(),
                scan_time_ms: start_time.elapsed().as_millis() as u64,
            };
        }

        // 0.1 EICAR (SHA-256 identity + prefix; web had a typo variant — accept both).
        if sha256_hex == EICAR_SHA256
            || sha256_hex == EICAR_SHA256_WEB_VARIANT
            || data.starts_with(EICAR_PREFIX)
        {
            detections.push(DetectionItem {
                layer: "Signature".to_string(),
                name: "EICAR-Test-File".to_string(),
                score: Some(1.0),
                details: Some("EICAR standard antivirus test file".to_string()),
            });
            max_score = max_score.max(1.0);
        }

        // 1. Authenticode & Signer Check
        let auth_info = if let Some(p) = disk_path {
            let _t = crate::memtrack::stage("scan:authenticode");
            Some(verify_authenticode(p))
        } else {
            let _t = crate::memtrack::stage("scan:authenticode");
            crate::signers::verify_authenticode_bytes(data)
        };
        let signer_details = auth_info
            .map(|info| evaluate_authenticode(&self.signers, info, &mut detections, &mut max_score));

        // 0.2 SHA-256 benign whitelist (NSRL / Tranco `.xf`, BinaryFuse32; web parity).
        // Gated on an empty detection list, so a malicious/PUA signer or an EICAR
        // hit above cannot be whitewashed.
        // Works for both on-disk files and raw memory byte scans.
        if detections.is_empty() && self.is_benign(&sha256_hex) {
            return StaticScanReport {
                target: target_name.to_string(),
                file_size,
                sha256: sha256_hex,
                verdict: "Clean".to_string(),
                max_threat_score: 0.0,
                detections: Vec::new(),
                signer_info: signer_details,
                pua_registry_matches: Vec::new(),
                extracted_objects: Vec::new(),
                scan_time_ms: start_time.elapsed().as_millis() as u64,
            };
        }

        // Fast-path ONLY for binaries that are cryptographically valid AND vetted in trusted_signers.yaml
        if signer_details.as_ref().map_or(false, |s| s.is_trusted) && detections.is_empty() {
            return StaticScanReport {
                target: target_name.to_string(),
                file_size,
                sha256: sha256_hex,
                verdict: "Clean".to_string(),
                max_threat_score: 0.0,
                detections: Vec::new(),
                signer_info: signer_details,
                pua_registry_matches: Vec::new(),
                extracted_objects: Vec::new(),
                scan_time_ms: start_time.elapsed().as_millis() as u64,
            };
        }

        // 0.3 YARA rule source or compiled YARA binary ruleset (signature file,
        // not a program). Rule files carry the exact strings/patterns malware
        // carries, so every content layer below would only produce false
        // positives on them. Only reached after hash layers and EICAR.
        if detections.is_empty() && (is_yara_rule_source(data, target_name) || is_compiled_yara_rules(data)) {
            diagnostics::log("yara-rule-file", &format!("{target_name}: YARA rule source, content layers skipped"));
            return StaticScanReport {
                target: target_name.to_string(),
                file_size,
                sha256: sha256_hex,
                verdict: "Clean".to_string(),
                max_threat_score: 0.0,
                detections: Vec::new(),
                signer_info: signer_details,
                pua_registry_matches: Vec::new(),
                extracted_objects: Vec::new(),
                scan_time_ms: start_time.elapsed().as_millis() as u64,
            };
        }

        // 2a. APK path (web parity): own forest + heuristics + capped YARA/HydraSig.
        // Runs even without the bundle so APKs never return Error.
        let is_apk_file = apk::is_apk(data, target_name);
        if is_apk_file {
            let _t = crate::memtrack::stage("scan:apk");
            if let Some(feats) = apk::apk_tree_features(data) {
                if let Some(prob) = self.ml.predict_apk(&feats) {
                    if prob >= apk_tree_threshold() {
                        detections.push(DetectionItem {
                            layer: "APK_ML".to_string(),
                            name: "MalwareNet.APK.HighConfidence".to_string(),
                            score: Some(prob),
                            details: Some(format!(
                                "APK tree-model malware probability: {:.2}%",
                                prob * 100.0
                            )),
                        });
                        max_score = max_score.max(prob);
                    }
                }
            }
            for h in apk::apk_heuristics(data, target_name) {
                detections.push(DetectionItem {
                    layer: "APK_Heuristic".to_string(),
                    name: h.name,
                    score: Some(h.score),
                    details: Some(h.details),
                });
                max_score = max_score.max(h.score);
            }
            // YARA-X over capped manifest+dex bytes (no full-archive OOM).
            let yara_bytes: Option<Vec<u8>> = apk::yara_input(data);
            let yara_slice: &[u8] = yara_bytes.as_deref().unwrap_or_else(|| {
                &data[..data.len().min(8 * 1024 * 1024)]
            });
            for name in self.yara.scan_bytes(yara_slice) {
                let score = yara_score(&name);
                detections.push(DetectionItem {
                    layer: "YARA".to_string(),
                    name,
                    score: Some(score),
                    details: None,
                });
                max_score = max_score.max(score);
            }
            // HydraSig over capped APK strings with APK file-type tags.
            {
                let strings = apk::apk_strings_capped(data);
                for hit in self.string_rules.scan_bytes(
                    yara_slice,
                    target_name,
                    &sha256_hex,
                    &strings,
                    false,
                    true,
                    10,
                    None,
                ) {
                    let name = if hit.rule.is_empty() {
                        "HydraSig.Match".to_string()
                    } else {
                        hit.rule.clone()
                    };
                    let mut details = hit.title.clone();
                    if let Some(ev) = hit.evidence.first() {
                        details.push_str(" | ");
                        details.push_str(&ev.chars().take(120).collect::<String>());
                    }
                    let score = hit.score as f32 / 100.0;
                    detections.push(DetectionItem {
                        layer: "HydraSig".to_string(),
                        name,
                        score: Some(score),
                        details: Some(details),
                    });
                    max_score = max_score.max(score);
                }
            }
        }

        // 3. ClamAV Engine (native-only; skipped for APKs — APKs use YARA/HydraSig/ML above
        // plus the generic archive rescan below via hydradragonextractor).
        if !is_apk_file {
            let clam_matches = if hydradragonextractor::detect_format(data).is_some() {
                self.clam.scan_bytes_direct(data, target_name)
            } else {
                self.clam.scan_bytes(data, target_name)
            };
            for m in clam_matches {
                let score = clam_score(&m.name);
                detections.push(DetectionItem {
                    layer: "ClamAV".to_string(),
                    name: m.name,
                    score: Some(score),
                    details: Some(format!("matched view {:?}", m.view)),
                });
                max_score = max_score.max(score);
            }
        }

        // 4. YARA-X Engine (capped 32 MB on huge files so giant samples stay panic-free).
        if !is_apk_file {
            let slice: &[u8] = if data.len() > 32 * 1024 * 1024 {
                &data[..32 * 1024 * 1024]
            } else {
                data
            };
            let yara_matches = self.yara.scan_bytes(slice);
            for y_name in yara_matches {
                let score = yara_score(&y_name);
                detections.push(DetectionItem {
                    layer: "YARA".to_string(),
                    name: y_name,
                    score: Some(score),
                    details: None,
                });
                max_score = max_score.max(score);
            }
        }

        // 4b. hydradragonsig string rules, evaluated by ITS engine (web parity).
        // Executable gating lives in the rules via FileType conditions;
        // the engine only tags the file (validated PE or not). Strings from the
        // same bytes the PE string ML disassembles (`pe_strings::decompile_slice`),
        // so the two share one disassembly.
        if !is_apk_file {
            let _t = crate::memtrack::stage("scan:hydrasig_prepare");
            let is_pe = find_valid_embedded_pe(data) == Some(0);
            let strings = pe_strings::extract_strings(pe_strings::decompile_slice(data));
            for hit in
                self.string_rules
                    .scan_bytes(data, target_name, &sha256_hex, &strings, is_pe, false, 10, None)
            {
                let name = if hit.rule.is_empty() {
                    "HydraSig.Match".to_string()
                } else {
                    hit.rule.clone()
                };
                let mut details = hit.title.clone();
                if let Some(ev) = hit.evidence.first() {
                    details.push_str(" | ");
                    details.push_str(&ev.chars().take(120).collect::<String>());
                }
                let score = hit.score as f32 / 100.0;
                detections.push(DetectionItem {
                    layer: "HydraSig".to_string(),
                    name,
                    score: Some(score),
                    details: Some(details),
                });
                max_score = max_score.max(score);
            }
        }

        // 5. Machine Learning (PE / JS) — verified via PE parser, zero extension dependency.
        let is_pe = file_type.pe_result.is_some()
            || file_type.file_type == filetype::FileKind::MsExe.as_str()
            || pefile_rs::PE::parse(data).is_ok();

        let is_js = file_type.source_language.as_deref() == Some("javascript")
            || is_js_content(data);

        // A compiled AutoIt stub is a tiny generic PE with an encrypted blob: the PE
        // model was trained on such files as malicious and scores every one of them
        // near 1.0, so it is skipped here and the file is judged by the signature
        // layers instead (YARA, ClamAV, HydraSig, string rules) plus the script the
        // AutoIt extractor recovers.
        let is_autoit_sample = hydradragonemu::unpacker::autoit::looks_like_autoit(data);

        if !is_apk_file {
            let _t = crate::memtrack::stage("scan:ml");
            if is_pe && !is_autoit_sample {
                if let Some(prob) = self.ml.predict_pe(data) {
                    if prob >= pe_tree_threshold() {
                        detections.push(DetectionItem {
                            layer: "PE_ML".to_string(),
                            name: "MalwareNet.PE.HighConfidence".to_string(),
                            score: Some(prob),
                            details: Some(format!("Malware probability: {:.2}%", prob * 100.0)),
                        });
                        max_score = max_score.max(prob);
                    }
                }
            } else if is_js {
                if let Ok(source) = std::str::from_utf8(data) {
                    if let Some(prob) = self.ml.predict_js(source) {
                        if prob >= js_tree_threshold() {
                            detections.push(DetectionItem {
                                layer: "JS_ML".to_string(),
                                name: "MalwareNet.JS.HighConfidence".to_string(),
                                score: Some(prob),
                                details: Some(format!("Malware probability: {:.2}%", prob * 100.0)),
                            });
                            max_score = max_score.max(prob);
                        }
                    }
                }
            }
        }

        // The PE model was skipped above: say so, so an analyst looking at a result
        // knows this file's score is a signature verdict and not a model verdict.
        if is_autoit_sample {
            detections.push(DetectionItem {
                layer: "Unpack_Analysis".to_string(),
                name: "PossibleFalsePositive.AutoItPeModelSkipped".to_string(),
                score: None,
                details: Some(
                    "Compiled AutoIt script: the PE machine-learning model was skipped for this file (it scores AutoIt stubs near 1.0, a known false-positive source). The verdict rests on the signature layers only. Treat a low-score result as possible clean."
                        .to_string(),
                ),
            });
        }

        // 5b. Deobfuscated JavaScript, scanned as an object of its own.
        if is_js && !is_apk_file {
            let _t = crate::memtrack::stage("scan:js_deobfuscate");
            if let Some(deob) = self.scan_deobfuscated_js(data, target_name, 1) {
                merge_deobfuscated(&deob, &mut detections, &mut max_score);
                extracted_objects.push(deob);
            }
        }

        // 6. hydradragonemu PE CPU Emulation & Unpacker (Tier 3: Conditional Generic Dynamic Unpacking)
        let is_pe_candidate = is_pe && data.len() >= 0x1000;
        // Preserve the packed file's own score before combining it with child
        // objects, so a clean unpacked payload can be reported as an FP review hint.
        let parent_score_before_unpack = max_score;
        // Fody/Costura: a .NET bundler deflates its dependency DLLs into manifest
        // resources that the loader only inflates in memory at startup, so nothing
        // else in the scan sees them. Carved statically (milliseconds, no emulation),
        // so it also runs when the PE model already scored the file high — from 0.95
        // up the emulation step below is skipped.
        if is_pe_candidate {
            let members = crate::memtrack::measure(
                "scan:costura_static",
                crate::memtrack::Kind::Scan,
                data.len(),
                || hydradragonemu::unpacker::costura::unpack(data),
            );
            for mem in members.iter().take(MAX_MEMBER_PAYLOADS) {
                if mem.data.len() <= 12 {
                    continue;
                }
                let obj = ScanObject::new(
                    format!("{target_name}.costura.{}", mem.name),
                    format!("{target_name} -> [hydradragonemu:Costura] {}", mem.name),
                    mem.data.clone(),
                    1,
                    "CosturaMember",
                )
                .with_parent(target_name, data);
                let extracted = self.scan_object(&obj);
                max_score = max_score.max(extracted.max_threat_score);
                for d in &extracted.detections {
                    detections.push(DetectionItem {
                        layer: format!("Costura_{}", d.layer),
                        name: format!("Costura:{}:{}", mem.name, d.name),
                        score: d.score,
                        details: d.details.clone(),
                    });
                }
                extracted_objects.push(extracted);
            }
        }
        // AutoIt / AutoHotkey: the compiled script is encrypted and deflated inside
        // the sample and only exists in memory at runtime. Recoving the source is
        // purely static (a few milliseconds, no emulation), so it runs before the
        // `should_unpack` gate too: the recovered `.au3` is scanned as a text object
        // of its own (YARA / ClamAV / HydraSig string rules see the script).
        if data.len() >= 0x400 {
            let items = crate::memtrack::measure(
                "scan:autoit_static",
                crate::memtrack::Kind::Scan,
                data.len(),
                || hydradragonemu::unpacker::autoit::extract(data),
            );
            for item in items.iter().take(MAX_MEMBER_PAYLOADS) {
                if item.data.len() <= 12 {
                    continue;
                }
                let obj = ScanObject::new(
                    format!("{target_name}.autoit.{}", item.name),
                    format!("{target_name} -> [hydradragonemu:AutoIt] {}", item.name),
                    item.data.clone(),
                    1,
                    "AutoItScript",
                )
                .with_parent(target_name, data);
                let extracted = self.scan_object(&obj);
                max_score = max_score.max(extracted.max_threat_score);
                for d in &extracted.detections {
                    detections.push(DetectionItem {
                        layer: format!("AutoIt_{}", d.layer),
                        name: format!("AutoIt:{}:{}", item.name, d.name),
                        score: d.score,
                        details: d.details.clone(),
                    });
                }
                extracted_objects.push(extracted);
            }
        }
        // Every PE is emulated (not only ones whose section names or entropy look
        // packed); the dump is used only when the program ran code it had written.
        let should_unpack = is_pe_candidate && (max_score < 0.95);

        if should_unpack {
            let _t = crate::memtrack::stage("scan:unpack");
            // The same bounded run as the ML features (`pe_combined::emulate`), done once
            // per file: when the PE model already looked inside, this is a cache hit.
            static VERBOSE_HYDRADRAGONEMU: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
            let verbose_hydradragonemu = *VERBOSE_HYDRADRAGONEMU.get_or_init(|| std::env::var_os("OPENEDR_VERBOSE_HYDRADRAGONEMU").is_some());
            let emu_start = verbose_hydradragonemu.then(std::time::Instant::now);
            if let Some(emu) = crate::ml::pe_combined::emulate(data) {
                if let Some(t) = emu_start {
                    eprintln!("[hydradragonemu] emulation for {} in {} ms", target_name, t.elapsed().as_millis());
                }
                {
                    let trace = &emu.trace;
                    // Scanned as a payload only when the program unpacked itself; a not
                    // packed program's image is the file it already is.
                    if let Some(dumped) = emu.dump.clone().filter(|_| emu.unpacked) {
                        {
                            if verbose_hydradragonemu {
                                eprintln!("[hydradragonemu] successfully unpacked {} bytes payload for {}", dumped.len(), target_name);
                            }
                            // The packed original is the parent: rules can see which
                            // APIs the shell hid (crypter by diff).
                            let obj = ScanObject::new(
                                format!("{target_name}.unpacked.bin"),
                                format!("{target_name} -> [hydradragonemu:Unpacked]"),
                                dumped,
                                1,
                                "UnpackedPE",
                            )
                            .with_parent(target_name, data);
                            let extracted = self.scan_object(&obj);

                            max_score = max_score.max(extracted.max_threat_score);
                            for d in &extracted.detections {
                                detections.push(DetectionItem {
                                    layer: format!("hydradragonemu_Unpacker_{}", d.layer),
                                    name: format!("Unpacked:{}", d.name),
                                    score: d.score,
                                    details: d.details.clone(),
                                });
                            }
                            if parent_score_before_unpack >= 0.85 && extracted.verdict == "Clean" {
                                detections.push(DetectionItem {
                                    layer: "Unpack_Analysis".to_string(),
                                    name: "PossibleFalsePositive.PackedShellOnly".to_string(),
                                    score: None,
                                    details: Some("The packed file triggered a malicious-level detection, but the successfully unpacked PE had no detections. Possible false positive; the original verdict is retained for review.".to_string()),
                                });
                            }
                            extracted_objects.push(extracted);
                        }
                    }

                    // If trace mode recorded API calls, evaluate HydraSig emulated_* conditions directly
                    if !trace.calls.is_empty() {
                        // Same bytes as step 4b: the decompiler strings come from its cache.
                        let strings = pe_strings::extract_strings(pe_strings::decompile_slice(data));
                        for hit in self.string_rules.scan_emulated(data, target_name, &sha256_hex, &strings, true, 10, trace) {
                            let name = if hit.rule.is_empty() {
                                "HydraSig.EmulatedMatch".to_string()
                            } else {
                                hit.rule.clone()
                            };
                            let mut details = hit.title.clone();
                            if let Some(ev) = hit.evidence.first() {
                                details.push_str(" | ");
                                details.push_str(&ev.chars().take(120).collect::<String>());
                            }
                            let score = hit.score as f32 / 100.0;
                            detections.push(DetectionItem {
                                layer: "Emulation_Trace_HydraSig".to_string(),
                                name,
                                score: Some(score),
                                details: Some(details),
                            });
                            max_score = max_score.max(score);
                        }
                    }
                }
            } else if verbose_hydradragonemu {
                eprintln!("[hydradragonemu] {} not emulated (no entry point, or the emulator cannot load it)", target_name);
            }
        }
        // Done with this file's emulation: do not keep its bytes in the per-thread cache.
        crate::ml::pe_combined::forget_emulation();

        // 6b. Classic file infectors (generic decryption). Emulate the control
        // transfer into the trailing section (entry point there, or a host
        // `call`/`jmp rel32` patched to it = EPO) until the body writes a page and
        // executes it. EPO + self-decryption is an infector; entry point in the tail
        // with the host code left intact is suspicious (protectors do it too). The
        // decrypted body is scanned like any other object, so a family signature
        // written for the decrypted bytes matches every infected copy.
        if is_pe_candidate {
            let _t = crate::memtrack::stage("scan:infector");
            if let Some(f) = hydradragonemu::infector::find_self_decrypting_body(data) {
                let is64 = data
                    .get(0x3c..0x40)
                    .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize)
                    .and_then(|o| data.get(o + 24..o + 26))
                    .map_or(false, |m| m == [0x0b, 0x02]);
                let plat = if is64 { "Win64" } else { "Win32" };
                let hit = if f.from_epo {
                    Some((format!("Virus.{plat}.Generic.EPO.SelfDecrypting"), 1.0f32))
                } else if f.host_code_intact {
                    Some((format!("Virus.{plat}.Generic.Appender.SelfDecrypting"), 0.70f32))
                } else {
                    None
                };
                if let Some((name, score)) = hit {
                    detections.push(DetectionItem {
                        layer: "Emulation".to_string(),
                        name,
                        score: Some(score),
                        details: Some(format!(
                            "control transfer at {:#x} ({}) into the trailing section; code executed at {:#x} from a page it wrote; decrypted {} bytes at {:#x}",
                            f.transfer_from,
                            if f.from_epo { "patched host call/jmp" } else { "entry point" },
                            f.wx_addr,
                            f.body.len(),
                            f.body_va
                        )),
                    });
                    max_score = max_score.max(score);
                }
                if f.body.len() > 12 {
                    let obj = ScanObject::new(
                        format!("{target_name}.decrypted.bin"),
                        format!("{target_name} -> [Emulation:Decrypted@{:#x}]", f.body_va),
                        f.body,
                        1,
                        "EmuDecrypted",
                    )
                    .with_parent(target_name, data);
                    let extracted = self.scan_object(&obj);
                    max_score = max_score.max(extracted.max_threat_score);
                    for d in &extracted.detections {
                        detections.push(DetectionItem {
                            layer: format!("Emulation_Decrypted_{}", d.layer),
                            name: format!("Decrypted:{}", d.name),
                            score: d.score,
                            details: d.details.clone(),
                        });
                    }
                    extracted_objects.push(extracted);
                }
            }
        }

        // 7. Heuristic: Trailing Null Bytes — PE files ONLY. Applies to any
        // non-APK buffer today, which false-positives on ordinary
        // preallocated/zero-filled files (sparse installers, LevelDB, sparse
        // images, DB files): they carry legitimate trailing 0x00 runs and
        // scored 0.80 for nothing. Gate on a VALIDATED PE image (MZ + sane
        // e_lfanew + PE\0\0), the only format where a big null tail is a
        // real packer/inflater signal.
        if !is_apk_file && find_valid_embedded_pe(data) == Some(0) {
            let _t = crate::memtrack::stage("scan:null_tail");
            let non_zero_end = data.iter().rposition(|&b| b != 0).map_or(0, |idx| idx + 1);
            let trailing_zeros = data.len() - non_zero_end;
            let is_inflated = (trailing_zeros >= 65536)
                || (data.len() > 1024 * 1024 && trailing_zeros as f64 / data.len() as f64 >= 0.20 && trailing_zeros >= 32768);

            if is_inflated && non_zero_end > 0 {
                detections.push(DetectionItem {
                    layer: "Heuristic".to_string(),
                    name: "Heuristic.File.InflatedNullPadding".to_string(),
                    score: Some(0.80),
                    details: Some(format!(
                        "Detected {} KB of trailing 0x00 null padding (stripped {} KB -> {} KB)",
                        trailing_zeros / 1024,
                        data.len() / 1024,
                        non_zero_end / 1024
                    )),
                });
                max_score = max_score.max(0.80);

                // Rescan stripped buffer as first-class object
                let stripped_data = data[..non_zero_end].to_vec();
                let obj = ScanObject::new(
                    format!("{target_name}.stripped.bin"),
                    format!("{target_name} -> [StrippedPadding]"),
                    stripped_data,
                    1,
                    "Stripped",
                );
                let extracted = self.scan_object(&obj);

                max_score = max_score.max(extracted.max_threat_score);
                for d in &extracted.detections {
                    detections.push(DetectionItem {
                        layer: format!("Heuristic_Stripped_{}", d.layer),
                        name: format!("Stripped:{}", d.name),
                        score: d.score,
                        details: d.details.clone(),
                    });
                }
                extracted_objects.push(extracted);
            }
        }

        // 8. Heuristic: PE Overlay Extraction & Embedded Executable Rescan
        if data.starts_with(b"MZ") && data.len() >= 0x200 {
            let _t = crate::memtrack::stage("scan:pe_overlay");
            if let Ok(pe) = pefile_rs::PE::parse(data) {
                let mut max_pe_offset: usize = 0;
                for sec in &pe.sections {
                    let sec_end = (sec.pointer_to_raw_data + sec.size_of_raw_data) as usize;
                    if sec_end > max_pe_offset {
                        max_pe_offset = sec_end;
                    }
                }
                if pe.optional_header.data_directories.len() > 4 {
                    let sec_dir = &pe.optional_header.data_directories[4]; // Security Directory (Certificate Table)
                    if sec_dir.virtual_address > 0 && sec_dir.size > 0 {
                        let cert_end = (sec_dir.virtual_address + sec_dir.size) as usize;
                        if cert_end > max_pe_offset {
                            max_pe_offset = cert_end;
                        }
                    }
                }

                if max_pe_offset > 0 && max_pe_offset < data.len() {
                    let overlay = &data[max_pe_offset..];
                    if overlay.len() >= 512 {
                        let embedded_pe_offset = find_valid_embedded_pe(overlay);
                        let has_embedded_pe = embedded_pe_offset.is_some();
                        let is_sfx_archive = overlay.starts_with(b"PK\x03\x04")
                            || overlay.starts_with(b"7z\xBC\xAF\x27\x1C")
                            || overlay.starts_with(b"Rar!\x1A\x07");

                        let obj = ScanObject::new(
                            "overlay.bin",
                            format!("{target_name} -> [PE:Overlay]"),
                            overlay.to_vec(),
                            1,
                            "Overlay",
                        );
                        let extracted = self.scan_object(&obj);
                        let overlay_confirmed = !extracted.detections.is_empty();

                        max_score = max_score.max(extracted.max_threat_score);
                        for d in &extracted.detections {
                            detections.push(DetectionItem {
                                layer: format!("Heuristic_Overlay_{}", d.layer),
                                name: format!("Overlay:{}", d.name),
                                score: d.score,
                                details: d.details.clone(),
                            });
                        }
                        extracted_objects.push(extracted);

                        // Standalone binder heuristic: validated MZ->PE only.
                        // SFX archives (7z/PK/Rar) without validated PE or engine hit: silent.
                        if has_embedded_pe {
                            let off = embedded_pe_offset.unwrap_or(0);
                            let _ = (off, is_sfx_archive);
                            detections.push(DetectionItem {
                                layer: "Heuristic_Overlay".to_string(),
                                name: "Heuristic.PE.EmbeddedExecutableOverlay".to_string(),
                                score: Some(0.85),
                                details: Some(format!(
                                    "Validated embedded PE image at overlay offset {} (overlay {} bytes)",
                                    off,
                                    overlay.len()
                                )),
                            });
                            max_score = max_score.max(0.85);
                        } else if overlay_confirmed {
                            // Engine already reported the payload; no extra heuristic needed.
                        } else {
                            // Legit SFX / large overlay with no validated PE and no engine hit: no detection.
                        }
                    }
                }
            }
        }

        // 9. Archive heuristics (encrypted bait, RLO names)
        let archive_hits = { let _t = crate::memtrack::stage("scan:archive_heuristics"); hydradragonextractor::heuristics::inspect_archive(data) };
        for hit in archive_hits {
            detections.push(DetectionItem {
                layer: "Heuristic_Archive".to_string(),
                name: hit.name.to_string(),
                score: Some(hit.score),
                details: Some(hit.details),
            });
            max_score = max_score.max(hit.score);
        }

        // 10. Archive Recursive Extraction & Zip Bomb Detection
        if hydradragonextractor::detect_format(data).is_some() {
            let _t = crate::memtrack::stage("scan:archive");
            // The PE model already extracted an installer (`pe_combined::inner_of`).
            let extracted = match crate::ml::pe_combined::take_extraction(data) {
                Some(entries) => Ok(entries),
                None => crate::memtrack::measure("scan:archive_extract", crate::memtrack::Kind::Scan, data.len(), || {
                    hydradragonextractor::extract_archive_from_bytes(data, false)
                }),
            };
            match extracted {
                Ok(entries) => {
                    let entries: Vec<_> = entries.into_iter().filter(|e| e.data.len() > 12).collect();
                    // Identical members (the same DLL in several folders of an installer)
                    // are scanned once; every copy still gets its own result.
                    let (unique, copy_of) = {
                        let _t = crate::memtrack::stage("scan:archive_dedup");
                        let mut first: std::collections::HashMap<[u8; 32], usize> = std::collections::HashMap::new();
                        let mut unique: Vec<usize> = Vec::new();
                        let copy_of: Vec<usize> = entries
                            .iter()
                            .enumerate()
                            .map(|(i, e)| {
                                let digest: [u8; 32] = Sha256::digest(&e.data).into();
                                *first.entry(digest).or_insert_with(|| {
                                    unique.push(i);
                                    unique.len() - 1
                                })
                            })
                            .collect();
                        (unique, copy_of)
                    };
                    // The first members (archive order) that can unpack get their payload
                    // scanned too.
                    let mut payloads = 0usize;
                    let scan_payload: Vec<bool> = unique
                        .iter()
                        .map(|&i| {
                            let d = &entries[i].data;
                            let yes = payloads < MAX_MEMBER_PAYLOADS && d.starts_with(b"MZ") && crate::ml::pe_combined::should_unpack(d);
                            payloads += yes as usize;
                            yes
                        })
                        .collect();
                    let scanned = self.scan_parallel(unique.len(), |u| {
                        let e = &entries[unique[u]];
                        let obj = ScanObject::new(e.name.clone(), format!("{target_name} -> {}", e.name), e.data.clone(), 1, "ArchiveMember");
                        self.scan_member(&obj, scan_payload[u])
                    });
                    let mut reported = vec![false; scanned.len()];
                    for (entry, &u) in entries.iter().zip(&copy_of) {
                        let member = &scanned[u];
                        let mut extracted = member.object.clone();
                        extracted.name = entry.name.clone();
                        extracted.path = format!("{target_name} -> {}", entry.name);
                        max_score = max_score.max(extracted.max_threat_score);
                        for d in &extracted.detections {
                            detections.push(DetectionItem {
                                layer: format!("Archive_{}", d.layer),
                                name: format!("Archive:{}:{}", entry.name, d.name),
                                score: d.score,
                                details: d.details.clone(),
                            });
                        }
                        // What the member's emulation found, once per distinct member.
                        if !std::mem::replace(&mut reported[u], true) {
                            for d in &member.emulated {
                                max_score = max_score.max(d.score.unwrap_or(0.0));
                                detections.push(d.clone());
                            }
                            for payload in &member.payloads {
                                max_score = max_score.max(payload.max_threat_score);
                                for d in &payload.detections {
                                    detections.push(DetectionItem {
                                        layer: format!("Archive_Unpacked_{}", d.layer),
                                        name: format!("Archive:{}:Unpacked:{}", member.object.name, d.name),
                                        score: d.score,
                                        details: d.details.clone(),
                                    });
                                }
                                extracted_objects.push(payload.clone());
                            }
                        }
                        extracted_objects.push(extracted);
                    }
                }
                Err(err) => {
                    if hydradragonextractor::is_bomb_error(&err) {
                        detections.push(DetectionItem {
                            layer: "Heuristic_Archive".to_string(),
                            name: "Heuristic.Archive.DecompressionBomb.ZipBomb".to_string(),
                            score: Some(1.0),
                            details: Some(format!("Decompression bomb (ZipBomb) detected: {}", err)),
                        });
                        max_score = max_score.max(1.0);
                    }
                }
            }
        }
        // Not taken above (the file is not an archive the extractor reads): not kept.
        crate::ml::pe_combined::forget_extraction();

        // Final Verdict calculation: score-gated only.
        // Low-score standalone heuristics must NOT become Malicious on their own.
        let verdict = if max_score >= 0.85 {
            "Malicious"
        } else if max_score >= 0.50 {
            "Suspicious"
        } else if !detections.is_empty() {
            "Suspicious"
        } else if let Some(ref sig) = signer_details {
            if sig.is_trusted {
                "Clean"
            } else {
                "Unknown"
            }
        } else {
            "Unknown"
        };

        StaticScanReport {
            target: target_name.to_string(),
            file_size,
            sha256: sha256_hex,
            verdict: verdict.to_string(),
            max_threat_score: max_score,
            detections,
            signer_info: signer_details,
            pua_registry_matches: Vec::new(),
            extracted_objects,
            scan_time_ms: start_time.elapsed().as_millis() as u64,
        }
    }

    /// Check hosts file for tampering, modifications, or security vendor blacklisting.
    pub fn check_hosts(&self, custom_path: Option<&Path>) -> HostsCheckReport {
        hosts::check_hosts_file(custom_path)
    }
    /// Restore the hosts file back to the clean default Microsoft Windows template.
    pub fn restore_hosts(&self, custom_path: Option<&Path>, backup: bool) -> HostsRestoreReport {
        hosts::restore_hosts_file(custom_path, backup)
    }

    /// Check registry path against puaRegPaths from ptm.local.src.
    pub fn check_registry(&self, reg_path: &str) -> RegistryCheckReport {
        let matches = self.pua_registry.matches(reg_path);
        let is_pua = !matches.is_empty();
        RegistryCheckReport {
            query_path: reg_path.to_string(),
            matched_patterns: matches,
            is_pua_autostart: is_pua,
        }
    }

    /// PUM check for one registry write an endpoint reported (OpenEDR
    /// `PUM_REGISTRY_CANDIDATE` in ptm.local.src). The hydradragonsig
    /// `registry_value` rules of `pum_registry_rules.yaml` judge the write
    /// itself (`RegistryEvent`), never this machine's registry: on the cloud
    /// server that would be the wrong computer.
    pub fn check_registry_content(&self, key_path: &str, value_name: &str, data: &str) -> RegistryContentCheckReport {
        let event = hydradragonsig::models::RegistryEvent {
            key: key_path.to_string(),
            value: value_name.to_string(),
            data: data.to_string(),
        };
        let hits = self.registry_content_rules.scan_registry_event(&event, 10);

        let matched_rules: Vec<String> = hits.iter().map(|h| h.rule.clone()).collect();
        let threat_name = hits.first().map(|h| h.title.clone());
        RegistryContentCheckReport {
            key_path: key_path.to_string(),
            value_name: value_name.to_string(),
            is_pum: !hits.is_empty(),
            matched_rules,
            threat_name,
        }
    }

    /// Returns the list of configured registry rule patterns.
    pub fn get_registry_targets(&self) -> Vec<String> {
        self.pua_registry.patterns().to_vec()
    }

    /// URL score via ML model (openedr_static strictly uses Machine Learning >= 0.9).
    /// Returns (probability, is_malicious, is_whitelisted, is_blacklisted).
    pub fn scan_url(&self, raw_url: &str) -> (f32, bool, bool, bool) {
        let prob = self.ml.predict_url(raw_url).unwrap_or(0.0);
        let is_malicious = prob >= 0.9;
        (prob, is_malicious, false, false)
    }

    pub fn url_model_loaded(&self) -> bool {
        self.ml.url_loaded()
    }

    /// Raw ML-only URL probability (no whitelist/CIDR gating).
    pub fn predict_url_raw(&self, raw_url: &str) -> Option<f32> {
        self.ml.predict_url(raw_url)
    }

    /// Full inspection via Rust YAML Threat Engine + optional page content
    /// (web parity: phishing forms, drainers, webhooks, YARA + JS ML).
    pub fn inspect_url_with_content(
        &self,
        raw_url: &str,
        liveness_code: i32,
        page_content: Option<&str>,
    ) -> crate::url_rules::UrlThreatReport {
        let host = url::Url::parse(raw_url)
            .or_else(|_| url::Url::parse(&format!("https://{}", raw_url)))
            .ok()
            .and_then(|u| u.host_str().map(|h| h.to_lowercase()))
            .unwrap_or_default();

        let (is_whitelisted, is_cidr_blacklisted) = self.check_whitelist_blacklist(&host);

        // ML model is evaluated if:
        // 1. Domain is NOT unconditionally whitelisted (or is explicitly unwhitelisted for ML)
        // 2. Domain is NOT already blacklisted by CIDR
        // (Liveness check does not gate ML; liveness remains info-only)
        let should_run_ml = (!is_whitelisted || self.url_engine.is_unwhitelisted(&host))
            && !is_cidr_blacklisted;

        let prob = if should_run_ml {
            self.ml.predict_url(raw_url).unwrap_or(0.0)
        } else {
            0.0
        };

        let mut report = self.url_engine.inspect(
            raw_url,
            is_whitelisted,
            is_cidr_blacklisted,
            prob,
            liveness_code,
            page_content,
            false,
        );

        // Threat-intel lists (hydradragon/website), for hosts no whitelist covers. A
        // listed host is judged even when its domain is dead: the list says what it is.
        if !is_whitelisted {
            if let Some(hit) = self.domain_intel.lookup(&host) {
                let malicious = hit.severity == "Malicious";
                report.detections.push(crate::url_rules::UrlRuleHit {
                    rule_id: format!("INTEL_{}", hit.category.to_ascii_uppercase()),
                    title: format!("Threat intel: {} list", hit.category),
                    severity: hit.severity.to_string(),
                    score: if malicious { 90 } else { 60 },
                    details: format!("'{}' is on the {} threat-intel list.", hit.listed, hit.category),
                });
                if malicious {
                    report.verdict = "Malicious".to_string();
                    report.risk_score = report.risk_score.max(90);
                    report.fp_mitigated = false;
                    report.verdict_reason = format!("Threat Intel (Malicious): '{}' is on the {} list.", hit.listed, hit.category);
                } else if report.verdict != "Malicious" {
                    report.verdict = "Suspicious".to_string();
                    report.risk_score = report.risk_score.max(60);
                    report.fp_mitigated = false;
                    report.verdict_reason = format!("Threat Intel (Suspicious): '{}' is on the {} list.", hit.listed, hit.category);
                }
            }
        }

        if let Some(body) = page_content {
            // 1. JS ML tree prediction on scripts/content
            if let Some(js_prob) = self.ml.predict_js(body) {
                if js_prob >= js_tree_threshold() {
                    report.detections.push(crate::url_rules::UrlRuleHit {
                        rule_id: "CONTENT_JS_ML_MALWARE".to_string(),
                        title: "MalwareNet JS Tree Classification".to_string(),
                        severity: "Malicious".to_string(),
                        score: (js_prob * 100.0).round() as u32,
                        details: format!("Page script classified as malicious by tree model: {:.1}%", js_prob * 100.0),
                    });
                    report.risk_score = report.risk_score.max((js_prob * 100.0).round() as u32);
                    report.verdict = "Malicious".to_string();
                    report.verdict_reason = format!("Content Decision (Malicious): Embedded script identified as malware by JS ML model ({:.1}%).", js_prob * 100.0);
                }
            }

            // 2. YARA-X rules on page content
            let yara_hits = self.yara.scan_bytes(body.as_bytes());
            for hit in yara_hits {
                // PUA / indicator rules: Suspicious, same as for files (see `yara_score`).
                let s = yara_score(&hit);
                let (severity, score) = if s < MALICIOUS_SCORE { ("Suspicious", (s * 100.0) as u32) } else { ("Malicious", 95) };
                report.detections.push(crate::url_rules::UrlRuleHit {
                    rule_id: "CONTENT_YARA_SIGNATURE".to_string(),
                    title: format!("YARA Match: {}", hit),
                    severity: severity.to_string(),
                    score,
                    details: format!("Page content matched YARA rule: {}", hit),
                });
                report.risk_score = report.risk_score.max(score);
                if s >= MALICIOUS_SCORE {
                    report.verdict = "Malicious".to_string();
                    report.verdict_reason = format!("Content Decision (Malicious): Page content matched YARA signature ({}).", hit);
                } else if report.verdict != "Malicious" {
                    report.verdict = "Suspicious".to_string();
                    report.verdict_reason = format!("Content Decision (Suspicious / PUA): Page content matched a PUA / indicator YARA rule ({}).", hit);
                }
            }
        }

        report
    }

    /// Full inspection via Rust YAML Threat Engine (no page content).
    pub fn inspect_url(&self, raw_url: &str, liveness_code: i32) -> crate::url_rules::UrlThreatReport {
        self.inspect_url_with_content(raw_url, liveness_code, None)
    }

    /// Load custom YAML threat rules (web parity). Returns count on success.
    pub fn load_url_rules(&mut self, yaml_str: &str) -> Result<usize, String> {
        self.url_engine.load_yaml(yaml_str)
    }

    /// Add a subdomain to the unwhitelist set at runtime (web parity).
    pub fn add_unwhitelisted_subdomain(&mut self, host: &str) {
        self.url_engine.add_unwhitelisted_subdomain(host);
    }

    /// Check if a host/subdomain is unwhitelisted (web parity).
    pub fn is_unwhitelisted_subdomain(&self, host: &str) -> bool {
        self.url_engine.is_unwhitelisted(host)
    }
}

/// Detection name for a signer-rule hit: the rule's malware `family` when it
/// names one (what an analyst searches for), otherwise the historical
/// `<Kind>: <value>` form, so rules without a family read exactly as before.
fn signer_rule_name(hit: &crate::signers::PatternItem, fallback: impl FnOnce() -> String) -> String {
    hit.meta
        .as_deref()
        .and_then(|m| m.family.clone())
        .unwrap_or_else(fallback)
}

/// Detection details for a signer-rule hit: `"<title>: <description>"` of the
/// rule that fired, falling back to the old "Matched <file>" text.
fn signer_rule_details(hit: &crate::signers::PatternItem, fallback: &str) -> String {
    hit.meta
        .as_deref()
        .and_then(|m| m.summary())
        .unwrap_or_else(|| fallback.to_string())
}

/// Largest rule file that is parsed to prove it is one (bigger files are scanned
/// normally).
const YARA_RULE_FILE_MAX: usize = 16 * 1024 * 1024;

/// True only for a file that IS a YARA rule source, not one that merely contains
/// a rule-looking block. Decided by content alone (no extension dependency, like
/// the rest of the engine):
///
/// 1. Plain UTF-8 text (no NUL bytes), at least one `rule NAME` declaration.
/// 2. The whole file parses as YARA (syntax only, with the YARA-X parser — no
///    compilation, ~3x faster). Anything outside rule syntax (a line of code, an
///    HTML page, a payload) is a syntax error, so a script cannot hide a working
///    payload behind a rule block.
pub fn is_yara_rule_source(data: &[u8], _name: &str) -> bool {
    if data.len() > YARA_RULE_FILE_MAX || data.len() < 16 {
        return false;
    }
    if data.contains(&0) {
        return false;
    }
    let text = match std::str::from_utf8(data.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(data)) {
        Ok(t) => t,
        Err(_) => return false,
    };
    // Cheap pre-check before parsing.
    let has_rule = text.lines().any(|l| {
        let mut w = l.split_whitespace();
        let mut first = w.next();
        while matches!(first, Some("private") | Some("global")) {
            first = w.next();
        }
        first == Some("rule") && w.next().is_some()
    });
    if !has_rule || !text.contains("condition") {
        return false;
    }
    let ast = yara_x_parser::ast::AST::from(yara_x_parser::Parser::new(text.as_bytes()));
    ast.errors().is_empty()
        && ast.items.iter().any(|i| matches!(i, yara_x_parser::ast::Item::Rule(_)))
}

const YARA_COMPILED_FILE_MAX: usize = 64 * 1024 * 1024;

/// True for compiled YARA (`.yarac`) and YARA-X binary rule files whose byte
/// arrays contain raw signature strings/hex patterns. Validated structurally by
/// magic header (`YARAX` or classic `YARA` versioned binary) and the absence of
/// any embedded PE image so an executable payload cannot smuggle past a spoofed
/// header.
pub fn is_compiled_yara_rules(data: &[u8]) -> bool {
    if data.len() < 32 || data.len() > YARA_COMPILED_FILE_MAX {
        return false;
    }
    if find_valid_embedded_pe(data).is_some() {
        return false;
    }
    if data.starts_with(b"YARAX") {
        return yara_x::Rules::deserialize(data).is_ok();
    }
    if data.starts_with(b"YARA") && data[4] != b'X' {
        return ((1..=64).contains(&data[4]) && (1..=64).contains(&data[5]))
            || (data[4] == 0 && (1..=64).contains(&data[5]));
    }
    false
}

fn find_valid_embedded_pe(data: &[u8]) -> Option<usize> {
    // Scan for MZ occurrences and validate as real PE images.
    // Prevents random "MZ" byte pairs in compressed SFX data from firing.
    if data.len() < 0x44 {
        return None;
    }
    let mut i = 0usize;
    while i + 0x40 < data.len() {
        if data[i] == b'M' && data[i + 1] == b'Z' {
            let e_off = i + 0x3C;
            if e_off + 4 <= data.len() {
                let e_lfanew = u32::from_le_bytes([data[e_off], data[e_off + 1], data[e_off + 2], data[e_off + 3]]) as usize;
                // e_lfanew is relative to this MZ candidate, must be sane.
                if e_lfanew < 0x04 || e_lfanew > 0x100000 {
                    i += 2;
                    continue;
                }
                let pe_off = i + e_lfanew;
                if pe_off + 6 <= data.len()
                    && data[pe_off] == b'P'
                    && data[pe_off + 1] == b'E'
                    && data[pe_off + 2] == 0
                    && data[pe_off + 3] == 0
                {
                    let num_sections = u16::from_le_bytes([data[pe_off + 4], data[pe_off + 5]]) as usize;
                    if num_sections >= 1 && num_sections <= 96 {
                        // Optional magic check (PE32=0x10b, PE32+=0x20b) when available.
                        let opt_off = pe_off + 24;
                        let valid_opt = if opt_off + 2 <= data.len() {
                            let magic = u16::from_le_bytes([data[opt_off], data[opt_off + 1]]);
                            magic == 0x10b || magic == 0x20b
                        } else {
                            true
                        };
                        if valid_opt {
                            return Some(i);
                        }
                    }
                }
            }
            i += 2;
        } else {
            i += 1;
        }
    }
    None
}

/// `MatchExplain` for an ML verdict: the definition lists probability, threshold and
/// every feature's value and log-odds contribution; evidence holds the top ten.
fn ml_explain(rule: &str, kind: &str, threshold: f32, e: &crate::ml::scanner::MlExplanation) -> MatchExplain {
    let fmt = |v: f32| if v.fract() == 0.0 && v.abs() < 1e12 { format!("{}", v as i64) } else { format!("{:.3}", v) };
    let mut def = format!(
        "Malware probability {:.2}% (threshold {:.2}%)\nlog-odds {:.3} = base {:.3} + feature contributions\n\nfeature = value  -> contribution (+ towards malware, - towards clean)\n",
        e.probability * 100.0,
        threshold * 100.0,
        e.raw_score,
        e.bias
    );
    for f in &e.features {
        def.push_str(&format!("{} = {}  -> {:+.3}\n", f.name, fmt(f.value), f.contribution));
    }
    MatchExplain {
        engine: "ML",
        score: e.probability,
        rule: rule.to_string(),
        kind: format!("{} · {:.2}% malware", kind, e.probability * 100.0),
        source: None,
        line: None,
        definition: Some(def),
        object_path: None,
        view: None,
        evidence: e.features.iter().filter(|f| f.contribution > 0.0).take(10).map(|f| format!("{}={} ({:+.2})", f.name, fmt(f.value), f.contribution)).collect(),
        ranges: Vec::new(),
    }
}

/// Strings the PE, JS, or APK content model read, split into malicious / benign / unknown
/// (`pe_strings_malicious.xf` / `pe_strings_benign.xf` / neither). Shown in the ML
/// definition (capped per class) and the malicious ones in the evidence.
fn append_string_breakdown(m: &mut MatchExplain, b: &crate::ml::pe_string_ml::PeStringBreakdown, kind: &str) {
    const SHOW: usize = 200;
    let clip = |s: &str| -> String { s.chars().take(160).collect::<String>().replace(['\r', '\n'], " ") };
    let def = m.definition.get_or_insert_with(String::new);
    if kind == "APK" {
        def.push_str(&format!(
            "\nStrings read by APK DEX/ELF content model: {} unique ({} malicious, {} benign, {} unknown; {} Dalvik method calls, protected: {})\n",
            b.total_unique,
            b.malicious.len(),
            b.benign.len(),
            b.unknown.len(),
            b.decompiler_strings,
            b.hydradragonemu_trace_strings > 0
        ));
    } else if kind == "JS" {
        def.push_str(&format!(
            "\nStrings read by JS deobfuscated content model: {} unique ({} malicious, {} benign, {} unknown; {} deobfuscator AST modifications, unpacked: {})\n",
            b.total_unique,
            b.malicious.len(),
            b.benign.len(),
            b.unknown.len(),
            b.decompiler_strings,
            b.hydradragonemu_trace_strings > 0
        ));
    } else {
        def.push_str(&format!(
            "\nStrings read by the content model: {} unique ({} malicious, {} benign, {} unknown; {} from disassembler, {} from emulation trace)\n",
            b.total_unique,
            b.malicious.len(),
            b.benign.len(),
            b.unknown.len(),
            b.decompiler_strings,
            b.hydradragonemu_trace_strings
        ));
    }
    for (label, list) in [("MALICIOUS", &b.malicious), ("UNKNOWN", &b.unknown), ("BENIGN", &b.benign)] {
        def.push_str(&format!("\n[{label}] {} string(s){}\n", list.len(), if list.len() > SHOW { format!(", first {SHOW}") } else { String::new() }));
        for s in list.iter().take(SHOW) {
            def.push_str(&format!("  {}\n", clip(s)));
        }
    }
    m.evidence.extend(b.malicious.iter().take(10).map(|s| format!("malicious string: {}", clip(s))));
}

/// The detections of a script's deobfuscated object, added to the script's own.
fn merge_deobfuscated(deob: &ExtractedObject, detections: &mut Vec<DetectionItem>, max_score: &mut f32) {
    *max_score = max_score.max(deob.max_threat_score);
    for d in &deob.detections {
        detections.push(DetectionItem {
            layer: format!("JS_Deobfuscated_{}", d.layer),
            name: format!("Deobfuscated:{}", d.name),
            score: d.score,
            details: d.details.clone(),
        });
    }
}

fn is_js_content(bytes: &[u8]) -> bool {
    let sample = if bytes.len() > 512 { &bytes[..512] } else { bytes };
    if let Ok(s) = std::str::from_utf8(sample) {
        s.contains("function") || s.contains("var ") || s.contains("const ") || s.contains("let ")
    } else {
        false
    }
}

/// Evaluates extracted Authenticode metadata against `SignerDb`, pushing any
/// `SignerRule` detections and computing final `is_trusted` after all publisher,
/// issuer, pinned thumbprint, and TSA checks complete.
fn evaluate_authenticode(
    signers: &SignerDb,
    info: crate::signers::AuthenticodeInfo,
    detections: &mut Vec<DetectionItem>,
    max_score: &mut f32,
) -> SignerDetails {
    let mut trusted_by_yaml = false;
    let mut trusted_rule = None;

    if let Some(ref signer) = info.signer_name {
        if let Some(hit) = signers.malicious_match(signer) {
            detections.push(DetectionItem {
                layer: "SignerRule".to_string(),
                name: signer_rule_name(hit, || format!("MaliciousSigner: {signer}")),
                score: Some(1.0),
                details: Some(signer_rule_details(hit, "Matched malicious_vendors.yaml")),
            });
            *max_score = max_score.max(1.0);
        } else if let Some(hit) = signers.pua_match(signer) {
            // PUA vendor: Suspicious / PUA, not Malicious (0.85 is the
            // Malicious cut-off, so the old 0.85 made every PUA signer malicious).
            detections.push(DetectionItem {
                layer: "SignerRule".to_string(),
                name: signer_rule_name(hit, || format!("PuaSigner: {signer}")),
                score: Some(CLAM_PUA_SCORE),
                details: Some(signer_rule_details(hit, "Matched pua_vendors.yaml")),
            });
            *max_score = max_score.max(CLAM_PUA_SCORE);
        } else if info.is_trusted {
            if let Some(hit) = signers.trusted_match(signer) {
                trusted_by_yaml = true;
                trusted_rule = hit.meta.as_deref().and_then(|m| m.summary());
            }
        }
    }

    // A certificate is abused by its issuing CA, not by the publisher
    // name it happens to carry: one compromised CA mints certificates
    // for arbitrary subjects, so a publisher-substring rule never sees
    // them. These two checks run on top of the publisher list rather
    // than instead of it.
    if let Some(ref issuer) = info.issuer {
        if let Some(hit) = signers.malicious_issuer_match(issuer) {
            detections.push(DetectionItem {
                layer: "SignerRule".to_string(),
                name: signer_rule_name(hit, || format!("MaliciousCertIssuer: {issuer}")),
                score: Some(1.0),
                details: Some(signer_rule_details(
                    hit,
                    "Matched malicious_vendors.yaml (signature_issuer_*)",
                )),
            });
            *max_score = max_score.max(1.0);
        } else if let Some(hit) = signers.pua_issuer_match(issuer) {
            detections.push(DetectionItem {
                layer: "SignerRule".to_string(),
                name: signer_rule_name(hit, || format!("PuaCertIssuer: {issuer}")),
                score: Some(CLAM_PUA_SCORE),
                details: Some(signer_rule_details(
                    hit,
                    "Matched pua_vendors.yaml (signature_issuer_*)",
                )),
            });
            *max_score = max_score.max(CLAM_PUA_SCORE);
        }
    }

    if let Some(ref tp) = info.thumbprint {
        if let Some(hit) = signers.pinned_thumbprint_match(tp) {
            detections.push(DetectionItem {
                layer: "SignerRule".to_string(),
                name: signer_rule_name(hit, || format!("PinnedCertificate: {tp}")),
                score: Some(1.0),
                details: Some(signer_rule_details(
                    hit,
                    "Matched malicious_vendors.yaml (signature_thumbprint_any)",
                )),
            });
            *max_score = max_score.max(1.0);
        }
    }

    // A timestamp authority the rules name as abusive is the
    // certificate-abuse case one layer down from the code signer.
    if let Some(ref tsa) = info.timestamp_signer {
        if let Some(hit) = signers.malicious_tsa_match(tsa) {
            detections.push(DetectionItem {
                layer: "SignerRule".to_string(),
                name: signer_rule_name(hit, || format!("MaliciousTimestampSigner: {tsa}")),
                score: Some(1.0),
                details: Some(signer_rule_details(
                    hit,
                    "Matched malicious_vendors.yaml (signature_timestamp_signer_*)",
                )),
            });
            *max_score = max_score.max(1.0);
        }
    }

    // Certificate validity (expired / not yet valid) and missing
    // countersignatures are NOT detections: legitimately signed scripts
    // (Python venv Activate.ps1, PSF / DigiCert, no timestamp) hit them.
    // The dashboard still shows the validity window as information.
    //
    // A binary is ONLY treated as trusted if:
    // 1. Its cryptographic signature passed WinVerifyTrust / Catalog verification (is_trusted == true).
    // 2. Its signer is explicitly verified against trusted signer rules (trusted_by_yaml == true).
    // 3. AND no malicious / PUA SignerRule (issuer, pinned thumbprint, TSA, etc.) matched.
    let has_signer_rule_hit = detections.iter().any(|d| d.layer == "SignerRule");
    let is_fully_trusted = info.is_trusted && trusted_by_yaml && !has_signer_rule_hit;

    SignerDetails {
        is_signed: info.is_signed,
        is_trusted: is_fully_trusted,
        signer_name: info.signer_name,
        status: info.status,
        is_catalog_signed: info.is_catalog_signed,
        issuer: info.issuer,
        chain_len: info.chain_len,
        thumbprint: info.thumbprint,
        not_before: info.not_before,
        not_after: info.not_after,
        timestamped: info.timestamped,
        timestamp_kind: info.timestamp_kind,
        timestamp_signer: info.timestamp_signer,
        timestamp_time: info.timestamp_time,
        trusted_rule: if is_fully_trusted { trusted_rule } else { None },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signers::AuthenticodeInfo;

    fn base_trusted_info() -> AuthenticodeInfo {
        AuthenticodeInfo {
            is_signed: true,
            is_trusted: true,
            signer_name: Some("Trusted Vendor Corp".to_string()),
            issuer: Some("Good Root CA".to_string()),
            status: "trusted".to_string(),
            thumbprint: Some("0123456789abcdef0123456789abcdef01234567".to_string()),
            timestamped: true,
            timestamp_signer: Some("Good TSA".to_string()),
            ..Default::default()
        }
    }

    #[test]
    fn malicious_signer_rules_cancel_is_fully_trusted() {
        let mut db = SignerDb::default();
        db.add_rules_yaml(
            r#"
rules:
  - id: t1
    title: "Trusted Vendor"
    verdict: trusted
    conditions:
      - type: signature_signer_equals
        value: "Trusted Vendor Corp"
  - id: bad-issuer
    title: "Compromised CA"
    verdict: malware
    family: "Trojan.CompromisedCA"
    conditions:
      - type: signature_issuer_equals
        value: "Bad Intermediate CA"
  - id: pua-issuer
    title: "PUA CA"
    verdict: pua
    family: "PUA.BadCA"
    conditions:
      - type: signature_issuer_equals
        value: "Shady PUA CA"
  - id: bad-tp
    title: "Leaked Cert"
    verdict: malware
    family: "Trojan.LeakedCert"
    conditions:
      - type: signature_thumbprint_equals
        value: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
  - id: bad-tsa
    title: "Abusive TSA"
    verdict: malware
    family: "Trojan.AbusiveTSA"
    conditions:
      - type: signature_timestamp_signer_equals
        value: "Evil TSA"
"#,
        )
        .expect("valid analyst signer rules");

        // 1. Clean trusted publisher with no adverse SignerRule hit
        let mut detections = Vec::new();
        let mut score = 0.0f32;
        let clean = evaluate_authenticode(&db, base_trusted_info(), &mut detections, &mut score);
        assert!(clean.is_trusted);
        assert_eq!(clean.trusted_rule.as_deref(), Some("Trusted Vendor"));
        assert!(detections.is_empty());

        // 2. Malicious issuer overrides trusted publisher
        let mut bad_issuer = base_trusted_info();
        bad_issuer.issuer = Some("Bad Intermediate CA".to_string());
        detections.clear();
        score = 0.0;
        let res = evaluate_authenticode(&db, bad_issuer, &mut detections, &mut score);
        assert!(!res.is_trusted);
        assert!(res.trusted_rule.is_none());
        assert_eq!(detections.len(), 1);
        assert_eq!(detections[0].name, "Trojan.CompromisedCA");

        // 3. PUA issuer overrides trusted publisher
        let mut pua_issuer = base_trusted_info();
        pua_issuer.issuer = Some("Shady PUA CA".to_string());
        detections.clear();
        score = 0.0;
        let res = evaluate_authenticode(&db, pua_issuer, &mut detections, &mut score);
        assert!(!res.is_trusted);
        assert!(res.trusted_rule.is_none());
        assert_eq!(detections.len(), 1);
        assert_eq!(detections[0].name, "PUA.BadCA");

        // 4. Pinned thumbprint overrides trusted publisher
        let mut bad_tp = base_trusted_info();
        bad_tp.thumbprint = Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string());
        detections.clear();
        score = 0.0;
        let res = evaluate_authenticode(&db, bad_tp, &mut detections, &mut score);
        assert!(!res.is_trusted);
        assert!(res.trusted_rule.is_none());
        assert_eq!(detections.len(), 1);
        assert_eq!(detections[0].name, "Trojan.LeakedCert");

        // 5. Malicious TSA overrides trusted publisher
        let mut bad_tsa = base_trusted_info();
        bad_tsa.timestamp_signer = Some("Evil TSA".to_string());
        detections.clear();
        score = 0.0;
        let res = evaluate_authenticode(&db, bad_tsa, &mut detections, &mut score);
        assert!(!res.is_trusted);
        assert!(res.trusted_rule.is_none());
        assert_eq!(detections.len(), 1);
        assert_eq!(detections[0].name, "Trojan.AbusiveTSA");
    }
}
