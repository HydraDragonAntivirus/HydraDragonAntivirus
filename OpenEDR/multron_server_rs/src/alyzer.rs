//! VirusKovAlyzer in the dashboard: deep look at one file (kept upload or a path on
//! this server) plus a hex editor. Port of the Lazarus `UVirusKovAlyzer` form; the
//! static report itself is `analyzer::analyze` (hashes, PE headers, sections with
//! entropy, imports, exports, strings, indicators).
//!
//! A file is opened once into memory and gets a token; the hex editor then reads
//! byte ranges, searches and saves a patched COPY by token. The original file is
//! never written. At most `MAX_DOCS` files and `MAX_DOCS_BYTES` stay open; the one
//! used longest ago is dropped first, and opening a file again replaces its old copy.

use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};

use axum::extract::{Query, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Json, Response};
use serde::Deserialize;
use sha2::{Digest, Sha256};

use hydradragonunicorn::unpacker::vm_devirt::BinaryDevirtConfig;

use crate::dashboard::AppState;

const MAX_DOCS: usize = 16;
/// Memory for open files together; the newest file always stays, whatever its size.
const MAX_DOCS_BYTES: usize = 1024 * 1024 * 1024;
/// Largest file opened (it is held in memory).
pub const MAX_OPEN_BYTES: u64 = 512 * 1024 * 1024;
const MAX_RANGE: usize = 1024 * 1024;
const MAX_STRINGS: usize = 50_000;

struct Doc {
    token: String,
    name: String,
    source: String,
    data: Arc<Vec<u8>>,
}

fn docs() -> &'static Mutex<VecDeque<Doc>> {
    static D: OnceLock<Mutex<VecDeque<Doc>>> = OnceLock::new();
    D.get_or_init(|| Mutex::new(VecDeque::new()))
}

/// The open file of a token; using it makes it the last one to be dropped.
pub(crate) fn doc(token: &str) -> Option<(String, Arc<Vec<u8>>)> {
    let mut g = docs().lock().unwrap();
    let i = g.iter().position(|d| d.token == token)?;
    let d = g.remove(i)?;
    let out = (d.name.clone(), Arc::clone(&d.data));
    g.push_back(d);
    Some(out)
}

/// Adds an open file: an older copy of the same file (same source and content) is
/// replaced, then the files used longest ago go until the limits hold.
fn add_doc(g: &mut VecDeque<Doc>, d: Doc) {
    g.retain(|o| !(o.source == d.source && o.data == d.data));
    g.push_back(d);
    let mut bytes: usize = g.iter().map(|o| o.data.len()).sum();
    while g.len() > 1 && (g.len() > MAX_DOCS || bytes > MAX_DOCS_BYTES) {
        if let Some(o) = g.pop_front() {
            bytes -= o.data.len();
        }
    }
}

fn err(code: StatusCode, msg: impl Into<String>) -> Response {
    (code, Json(serde_json::json!({ "error": msg.into() }))).into_response()
}

fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

#[derive(Deserialize)]
pub struct OpenBody {
    /// SHA-256 of a file kept in multron_incoming.
    #[serde(default)]
    sha256: String,
    /// Or a path on this server (the dashboard only answers on localhost).
    #[serde(default)]
    path: String,
}

/// Opens a file and returns its token, the static report, the engine/human verdict
/// we already have, and the signer seen at the last scan.
pub async fn handle_open(State(app): State<Arc<AppState>>, Json(b): Json<OpenBody>) -> Response {
    let eng = Arc::clone(&app.engine);
    let sha_in = b.sha256.trim().to_ascii_uppercase();
    let path_in = b.path.trim().trim_matches('"').to_string();
    let t = std::time::Instant::now();
    let loaded =
        tokio::task::spawn_blocking(move || -> Result<(String, String, Vec<u8>), String> {
            if !sha_in.is_empty() {
                let k = eng
                    .find_kept(&sha_in)
                    .ok_or_else(|| crate::missing_files::explain(&sha_in))?;
                let data = k.read().ok_or("the kept file could not be read")?;
                Ok((k.name.clone(), k.path.display().to_string(), data))
            } else if !path_in.is_empty() {
                let p = PathBuf::from(&path_in);
                let meta = std::fs::metadata(&p).map_err(|e| format!("{path_in}: {e}"))?;
                if !meta.is_file() {
                    return Err(format!("{path_in} is not a file"));
                }
                if meta.len() > MAX_OPEN_BYTES {
                    return Err(format!(
                        "file is larger than {} MB",
                        MAX_OPEN_BYTES / (1024 * 1024)
                    ));
                }
                let data = std::fs::read(&p).map_err(|e| format!("{path_in}: {e}"))?;
                let name = p
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_default();
                Ok((name, path_in, data))
            } else {
                Err("give a SHA-256 of a kept file or a path".into())
            }
        })
        .await;
    let (name, source, data) = match loaded {
        Ok(Ok(v)) => v,
        Ok(Err(e)) => return err(StatusCode::BAD_REQUEST, e),
        Err(e) => return err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    if data.len() as u64 > MAX_OPEN_BYTES {
        return err(
            StatusCode::BAD_REQUEST,
            format!("file is larger than {} MB", MAX_OPEN_BYTES / (1024 * 1024)),
        );
    }
    let read_ms = t.elapsed().as_millis();
    open_doc(&app, name, source, data, read_ms).await
}

/// URL model score at or above which an embedded URL is listed (the URL scanner's
/// malicious threshold).
const URL_ML_THRESHOLD: f32 = 0.9;

/// Scores the URLs the analyzer found with the URL scanner's ML model and adds an
/// INFO indicator for the ones it calls malicious: a possible C2 / payload link.
/// Info only, never a verdict: ad-block filter lists (uBlock Origin, EasyList),
/// hosts files and security tools carry thousands of malicious URLs on purpose.
/// Returns every scored URL (highest first) for the report.
fn url_ml_indicator(
    eng: &crate::engine_adapter::EngineAdapter,
    report: &mut crate::analyzer::FileReport,
) -> Vec<serde_json::Value> {
    if report.strings.urls.is_empty() {
        return Vec::new();
    }
    let Some(mut scores) = eng.url_ml_scores(&report.strings.urls) else {
        return Vec::new();
    };
    scores.sort_by(|a, b| b.1.total_cmp(&a.1));
    let flagged: Vec<String> = scores
        .iter()
        .filter(|(_, p)| *p >= URL_ML_THRESHOLD)
        .take(10)
        .map(|(u, p)| format!("{u} ({p:.2})"))
        .collect();
    let n = scores
        .iter()
        .filter(|(_, p)| *p >= URL_ML_THRESHOLD)
        .count();
    if n > 0 {
        report.indicators.push(crate::analyzer::Indicator {
            severity: "info",
            id: "url_ml",
            detail: format!(
                "URL model flags {n} of {} embedded URL(s) as malicious, possible C2 / payload link (info only: filter lists such as uBlock Origin / EasyList and hosts files contain many): {}",
                scores.len(),
                flagged.join(", ")
            ),
        });
    }
    scores
        .into_iter()
        .map(|(u, p)| serde_json::json!({ "url": u, "score": (p * 1000.0).round() / 1000.0, "flagged": p >= URL_ML_THRESHOLD }))
        .collect()
}

/// `read_ms`: how long finding and reading the file took (for the timing log line).
async fn open_doc(
    app: &Arc<AppState>,
    name: String,
    source: String,
    data: Vec<u8>,
    read_ms: u128,
) -> Response {
    let data = Arc::new(data);
    let (d2, n2, eng) = (Arc::clone(&data), name.clone(), Arc::clone(&app.engine));
    let (report, url_ml, analyze_ms, url_ms) = match tokio::task::spawn_blocking(move || {
        let t = std::time::Instant::now();
        let mut report = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            crate::analyzer::analyze(&d2, &n2)
        }))
        .ok()?;
        let analyze_ms = t.elapsed().as_millis();
        let t = std::time::Instant::now();
        let url_ml = url_ml_indicator(&eng, &mut report);
        Some((report, url_ml, analyze_ms, t.elapsed().as_millis()))
    })
    .await
    {
        Ok(Some(r)) => r,
        _ => {
            return err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "the analyzer failed on this file",
            );
        }
    };
    let t = std::time::Instant::now();
    let sha = report.hashes.sha256.to_ascii_lowercase();
    let token = format!(
        "{}-{}",
        &sha[..16.min(sha.len())],
        chrono::Utc::now().timestamp_millis()
    );
    {
        let mut g = docs().lock().unwrap();
        add_doc(
            &mut g,
            Doc {
                token: token.clone(),
                name: name.clone(),
                source: source.clone(),
                data: Arc::clone(&data),
            },
        );
    }
    let insight = app.threat_intel.get(&sha);
    let review = app.threat_intel.reviews.get(&sha);
    let cached = crate::cache::parse_sha(&sha).and_then(|s| app.scan_server.cache.get(&s));
    let lookup_ms = t.elapsed().as_millis();
    // Where an open goes slow (a slow disk, a big file, many URLs for the model).
    eprintln!(
        "[alyzer] opened {name} ({} KB) in {} ms: read {read_ms} ms, analyze {analyze_ms} ms, URL model {url_ms} ms ({} URLs), lookups {lookup_ms} ms",
        data.len() / 1024,
        read_ms + analyze_ms + url_ms + lookup_ms,
        url_ml.len()
    );
    Json(serde_json::json!({
        "ok": true,
        "token": token,
        "name": name,
        "source": source,
        "size": data.len(),
        "report": report,
        "url_ml": url_ml,
        "engine": insight.as_ref().map(|i| serde_json::json!({
            "verdict": i.verdict, "threat": i.threat_name, "seen": i.seen_count,
            "first_seen": i.first_seen, "last_seen": i.last_seen, "file_names": i.file_names, "folders": i.folders, "full_folders": i.full_folders, "sightings": i.sightings,
            "detections": i.detections,
        })),
        "engine_detail": cached.as_ref().and_then(|c| c.detail.clone()),
        "signer": insight.as_ref().and_then(|i| i.signer.clone()),
        "human": review.as_ref().map(|r| r.to_dashboard_json()),
        "virustotal": crate::human_review::virustotal_url(&sha),
        "viruskov": crate::human_review::viruskov_url(&sha),
    }))
    .into_response()
}

#[derive(Deserialize)]
pub struct RangeQuery {
    token: String,
    #[serde(default)]
    offset: u64,
    #[serde(default)]
    len: usize,
}

/// Raw bytes [offset, offset+len) of an open file (len capped at 1 MB).
pub async fn handle_bytes(Query(q): Query<RangeQuery>) -> Response {
    let Some((_, data)) = doc(&q.token) else {
        return err(
            StatusCode::NOT_FOUND,
            "file is not open any more, open it again",
        );
    };
    let start = (q.offset as usize).min(data.len());
    let end = start
        .saturating_add(q.len.clamp(1, MAX_RANGE))
        .min(data.len());
    (
        [
            (header::CONTENT_TYPE, "application/octet-stream"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        data[start..end].to_vec(),
    )
        .into_response()
}

#[derive(Deserialize)]
pub struct DisasmQuery {
    token: String,
    /// "auto" (from the file header) or x86, x64, arm, thumb, arm64.
    #[serde(default)]
    arch: String,
    /// Where to start: empty / "entry", a virtual address in hex ("401000" or
    /// "0x401000"), or a file offset as "o:400" / "o:0x400".
    #[serde(default)]
    at: String,
    #[serde(default)]
    count: usize,
}

fn parse_hex(s: &str) -> Option<u64> {
    let s = s.trim();
    let s = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s);
    u64::from_str_radix(&s.replace(['_', '`', ' '], ""), 16).ok()
}

/// Disassembly of an open file: layout (format, architecture, entry, sections) and up
/// to `count` instructions from the chosen place.
pub async fn handle_disasm(Query(q): Query<DisasmQuery>) -> Response {
    let Some((_, data)) = doc(&q.token) else {
        return err(
            StatusCode::NOT_FOUND,
            "file is not open any more, open it again",
        );
    };
    let layout = crate::disasm::Layout::of(&data);
    let arch = match q.arch.trim() {
        "" | "auto" => layout.arch.unwrap_or(crate::disasm::Arch::X64),
        a => match crate::disasm::Arch::parse(a) {
            Some(a) => a,
            None => return err(StatusCode::BAD_REQUEST, format!("unknown architecture {a}")),
        },
    };
    let at = q.at.trim();
    let start = if at.is_empty() || at.eq_ignore_ascii_case("entry") {
        layout
            .entry
            .and_then(|va| layout.va_to_off(va))
            .or_else(|| {
                layout
                    .regions
                    .iter()
                    .find(|r| r.exec && r.file_size > 0)
                    .map(|r| r.offset)
            })
            .unwrap_or(0)
    } else if let Some(o) = at.strip_prefix("o:").or_else(|| at.strip_prefix("O:")) {
        match parse_hex(o) {
            Some(o) if (o as usize) < data.len() => o,
            _ => return err(StatusCode::BAD_REQUEST, "offset is outside the file"),
        }
    } else {
        match parse_hex(at).map(|va| (va, layout.va_to_off(va))) {
            Some((_, Some(o))) if (o as usize) < data.len() => o,
            Some((va, _)) => {
                return err(
                    StatusCode::BAD_REQUEST,
                    format!("{va:#x} is not backed by bytes in the file"),
                );
            }
            None => {
                return err(
                    StatusCode::BAD_REQUEST,
                    "give an address in hex (401000), o:offset or entry",
                );
            }
        }
    };
    let count = if q.count == 0 { 300 } else { q.count };
    let insns = crate::disasm::disassemble(&data, &layout, arch, start, count);
    let next = insns
        .last()
        .map(|i| i.offset + (i.bytes.len() as u64 + 1) / 3);
    Json(serde_json::json!({
        "format": layout.format,
        "arch": arch,
        "detected_arch": layout.arch,
        "image_base": layout.image_base,
        "entry": layout.entry,
        "regions": layout.regions,
        "start_offset": start,
        "start_va": layout.off_to_va(start),
        "next_offset": next.filter(|n| (*n as usize) < data.len()),
        "insns": insns,
    }))
    .into_response()
}

// ---------------- the scanner's own extractor, decompiler and unpacker ----------------

#[derive(Deserialize)]
pub struct TokenQuery {
    token: String,
}

/// Archive contents (hydradragonextractor, as the engine uses it) and the archive
/// heuristics (encrypted bait, RLO names, ...).
pub async fn handle_archive(Query(q): Query<TokenQuery>) -> Response {
    let Some((_, data)) = doc(&q.token) else {
        return err(
            StatusCode::NOT_FOUND,
            "file is not open any more, open it again",
        );
    };
    let r = tokio::task::spawn_blocking(move || {
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let format = hydradragonextractor::detect_format(&data);
            let heur: Vec<serde_json::Value> = hydradragonextractor::heuristics::inspect_archive(&data)
                .into_iter()
                .map(|h| serde_json::json!({"name": h.name, "score": h.score, "details": h.details, "entry": h.entry_name}))
                .collect();
            let (entries, error) = match format {
                None => (Vec::new(), None),
                Some(_) => match hydradragonextractor::list_entries(&data) {
                    Ok(v) => (v.into_iter().map(|e| serde_json::json!({"name": e.name, "size": e.size})).collect::<Vec<_>>(), None),
                    Err(e) => (Vec::new(), Some(e.to_string())),
                },
            };
            serde_json::json!({"ok": true, "format": format, "entries": entries, "error": error, "heuristics": heur})
        }))
    })
    .await;
    match r {
        Ok(Ok(v)) => Json(v).into_response(),
        _ => err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "the extractor failed on this file",
        ),
    }
}

#[derive(Deserialize)]
pub struct ArchiveOpenBody {
    token: String,
    name: String,
}

/// Extracts one archive entry and opens it as a new document.
pub async fn handle_archive_open(
    State(app): State<Arc<AppState>>,
    Json(b): Json<ArchiveOpenBody>,
) -> Response {
    let Some((parent, data)) = doc(&b.token) else {
        return err(
            StatusCode::NOT_FOUND,
            "file is not open any more, open it again",
        );
    };
    let entry = b.name.clone();
    let r = tokio::task::spawn_blocking(move || {
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            hydradragonextractor::extract_entry(&data, &entry).map_err(|e| e.to_string())
        }))
        .unwrap_or_else(|_| Err("the extractor failed".into()))
    })
    .await;
    let bytes = match r {
        Ok(Ok(b)) => b,
        Ok(Err(e)) => return err(StatusCode::BAD_REQUEST, e),
        Err(e) => return err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    if bytes.len() as u64 > MAX_OPEN_BYTES {
        return err(
            StatusCode::BAD_REQUEST,
            format!("entry is larger than {} MB", MAX_OPEN_BYTES / (1024 * 1024)),
        );
    }
    let name = b
        .name
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(&b.name)
        .to_string();
    open_doc(&app, name, format!("{parent} › {}", b.name), bytes, 0).await
}

#[derive(Deserialize)]
pub struct DecompileQuery {
    token: String,
    #[serde(default)]
    min: usize,
    /// Also include plain ASCII / UTF-16 runs (the Strings tab has those already).
    #[serde(default)]
    all: bool,
}

/// hydradragondecompiler (decompiler-lite): strings the code references by address,
/// strings built on the stack and characteristic opcode patterns (API hashing, PEB
/// walks, indirect syscalls).
pub async fn handle_decompile(Query(q): Query<DecompileQuery>) -> Response {
    let Some((_, data)) = doc(&q.token) else {
        return err(
            StatusCode::NOT_FOUND,
            "file is not open any more, open it again",
        );
    };
    let all = q.all;
    let min = if q.min == 0 { 5 } else { q.min.clamp(2, 64) };
    let r = tokio::task::spawn_blocking(move || {
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let opts = hydradragondecompiler::ExtractOptions {
                min_len: min,
                ascii: all,
                wide: all,
                max_strings: 50_000,
                ..Default::default()
            };
            hydradragondecompiler::extract_strings(&data, &opts)
        }))
    })
    .await;
    match r {
        Ok(Ok(list)) => {
            let mut counts = std::collections::BTreeMap::<String, usize>::new();
            let items: Vec<serde_json::Value> = list
                .into_iter()
                .map(|s| {
                    let kind = format!("{:?}", s.kind);
                    *counts.entry(kind.clone()).or_default() += 1;
                    serde_json::json!({"kind": kind, "text": s.text, "offset": s.offset})
                })
                .collect();
            Json(serde_json::json!({"ok": true, "counts": counts, "items": items})).into_response()
        }
        _ => err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "the decompiler failed on this file",
        ),
    }
}

/// Default emulation time limit when the request does not set one (`UnpackerEngine::emu`).
const UNPACK_TIMEOUT_SECS: u64 = 30;
/// Upper bound for `timeout_secs` (the same 15 minutes the devirtualizer request gets).
const UNPACK_MAX_TIMEOUT_SECS: u64 = 15 * 60;
/// Upper bound for `max_instructions`.
const UNPACK_MAX_INSNS: usize = 1_000_000_000;

/// Optional Unicorn run settings for `handle_unpack` (analyzer-only tuning: how long
/// and how far the emulation may go, and which stops apply). Every field is optional;
/// missing ones keep the engine's own default (the packer profile picked for the sample).
#[derive(Deserialize, Default, Clone, Copy)]
#[serde(default, deny_unknown_fields)]
pub struct UnpackConfigIn {
    /// Emulation time limit in seconds (default 30, clamped to 1..=900).
    timeout_secs: Option<u64>,
    /// Instruction budget for the whole run (0 = no limit).
    max_instructions: Option<usize>,
    /// Collect the API / behavior trace.
    trace_mode: Option<bool>,
    /// Stop on executing a page the run wrote (empty = the packer profile's setting).
    write_execute: Option<bool>,
    /// Stop on leaving the packer profile's allowed sections (empty = its own setting).
    section_hopping: Option<bool>,
    /// Map zeroed pages on unmapped accesses instead of stopping.
    map_on_fault: Option<bool>,
    /// Ignore the packer profile's end address and run as far as the image goes.
    ignore_end_addr: Option<bool>,
}

/// `UnpackConfigIn` with every limit resolved; the stop overrides stay `Option` so an
/// unset one keeps the packer profile.
#[derive(Clone, Copy)]
struct UnpackSettings {
    timeout_secs: u64,
    max_instructions: usize,
    trace_mode: Option<bool>,
    write_execute: Option<bool>,
    section_hopping: Option<bool>,
    map_on_fault: bool,
    ignore_end_addr: bool,
}

impl UnpackConfigIn {
    fn resolve(self) -> UnpackSettings {
        UnpackSettings {
            timeout_secs: self
                .timeout_secs
                .unwrap_or(UNPACK_TIMEOUT_SECS)
                .clamp(1, UNPACK_MAX_TIMEOUT_SECS),
            max_instructions: self.max_instructions.unwrap_or(0).min(UNPACK_MAX_INSNS),
            trace_mode: self.trace_mode,
            write_execute: self.write_execute,
            section_hopping: self.section_hopping,
            map_on_fault: self.map_on_fault.unwrap_or(false),
            ignore_end_addr: self.ignore_end_addr.unwrap_or(false),
        }
    }
}

impl UnpackSettings {
    /// One-line summary of the active settings, like the devirtualizer's budget line.
    fn describe(self, trace: bool, write_execute: bool, section_hopping: bool) -> String {
        format!(
            "time<={}s insns<={} trace={} wx={} hopping={} map_faults={} end={}",
            self.timeout_secs,
            if self.max_instructions == 0 {
                "unlimited".to_string()
            } else {
                self.max_instructions.to_string()
            },
            if trace { "on" } else { "off" },
            if write_execute { "stop" } else { "continue" },
            if section_hopping { "stop" } else { "continue" },
            if self.map_on_fault { "on" } else { "off" },
            if self.ignore_end_addr {
                "unbounded"
            } else {
                "profile"
            },
        )
    }
}

/// Body of the unpack endpoint: the open document token plus optional Unicorn run
/// settings. `{ token }` alone stays valid (defaults).
#[derive(Deserialize)]
pub struct UnpackBody {
    token: String,
    #[serde(default)]
    config: Option<UnpackConfigIn>,
}

/// Unicorn PE emulation (hydradragonunicorn, the engine's own unpacker): runs the
/// file in the emulator, dumps the memory image and opens it as a new document.
/// Optional `config` tunes the Unicorn run (time/instruction budget, stops, trace);
/// missing fields keep the engine's defaults.
pub async fn handle_unpack(
    State(app): State<Arc<AppState>>,
    Json(b): Json<UnpackBody>,
) -> Response {
    let Some((name, data)) = doc(&b.token) else {
        return err(
            StatusCode::NOT_FOUND,
            "file is not open any more, open it again",
        );
    };
    if !data.starts_with(b"MZ") {
        return err(
            StatusCode::BAD_REQUEST,
            "the Unicorn unpacker runs PE files only",
        );
    }
    let started = std::time::Instant::now();
    let settings = b.config.unwrap_or_default().resolve();
    let (tx, rx) = tokio::sync::oneshot::channel::<Result<(Vec<u8>, String, String), String>>();
    // The emulator needs a big stack (as in the engine's scan threads).
    let spawned = std::thread::Builder::new()
        .name("alyzer-unicorn".into())
        .stack_size(64 * 1024 * 1024)
        .spawn(move || {
            let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(
                move || -> Result<(Vec<u8>, String, String), String> {
                    use hydradragonunicorn::unpacker::engine::{
                        Sample, UnpackerEngine, entrypoint,
                    };
                    let sample =
                        Sample::from_bytes(&data).map_err(|e| format!("not loadable: {e}"))?;
                    let mut un = UnpackerEngine::new(sample, "memory");
                    let trace = settings.trace_mode.unwrap_or(un.trace_mode);
                    un = un.with_trace_mode(trace);
                    let write_execute = settings
                        .write_execute
                        .unwrap_or(un.sample.unpacker.write_execute_control);
                    let section_hopping = settings
                        .section_hopping
                        .unwrap_or(un.sample.unpacker.section_hopping_control);
                    let summary = settings.describe(trace, write_execute, section_hopping);
                    un.init_uc()
                        .map_err(|e| format!("emulator setup failed: {e}"))?;
                    un.set_controls(write_execute, section_hopping);
                    if settings.ignore_end_addr {
                        un.set_end_addr(u64::MAX);
                    }
                    if settings.map_on_fault {
                        un.set_map_on_fault(true);
                    }
                    let ep = entrypoint(&un.sample.opt_header);
                    let status = match un.emu_from(
                        ep,
                        settings.timeout_secs.saturating_mul(1_000_000),
                        settings.max_instructions,
                    ) {
                        Ok(()) => "emulation finished".to_string(),
                        Err(e) => format!("emulation stopped: {e}"),
                    };
                    let dumped = un
                        .dump_bytes()
                        .map_err(|e| format!("{status}; dump failed: {e}"))?;
                    Ok((dumped, status, summary))
                },
            ))
            .unwrap_or_else(|_| Err("the emulator crashed on this file".into()));
            let _ = tx.send(r);
        });
    if let Err(e) = spawned {
        return err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    }
    let (dumped, status, settings_text) = match rx.await {
        Ok(Ok(v)) => v,
        Ok(Err(e)) => return err(StatusCode::BAD_REQUEST, e),
        Err(_) => {
            return err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "the emulator thread ended without an answer",
            );
        }
    };
    let original = doc(&b.token).map(|(_, d)| d);
    if dumped.is_empty()
        || original
            .as_deref()
            .is_some_and(|o| o.as_slice() == dumped.as_slice())
    {
        return Json(serde_json::json!({
            "ok": false,
            "message": format!(
                "{status} in {} ms; the memory image is the same as the file (nothing unpacked). {settings_text}",
                started.elapsed().as_millis()
            )
        }))
        .into_response();
    }
    let mut resp = open_doc(
        &app,
        format!("{name}.unpacked.bin"),
        format!(
            "{name} › Unicorn unpack ({status}, {} ms)",
            started.elapsed().as_millis()
        ),
        dumped,
        0,
    )
    .await;
    resp.headers_mut().insert(
        "X-Unpack-Status",
        axum::http::HeaderValue::from_str(
            &status
                .chars()
                .filter(|c| c.is_ascii() && !c.is_control())
                .collect::<String>(),
        )
        .unwrap_or(axum::http::HeaderValue::from_static("done")),
    );
    resp
}

/// How long the dashboard waits for one devirtualization. The lifter has its own
/// per-entry limits (`BinaryDevirtConfig`); this only bounds the whole request. A run
/// that is still going when it expires finishes on its own thread and is dropped.
const DEVIRT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15 * 60);

/// Optional lifter budgets for `handle_devirt` (analyzer-only settings: they tune
/// how far the symbolic lift may go, never what is sound — a lifted function is
/// always validated the same way). Every field is optional; missing ones keep the
/// lifter's own defaults (`BinaryDevirtConfig::default`).
#[derive(Deserialize, Default, Clone, Copy)]
#[serde(default, deny_unknown_fields)]
pub struct DevirtConfigIn {
    /// Cap on discovered entries lifted per run.
    max_entries: Option<usize>,
    /// Blocks per entry.
    max_blocks_per_entry: Option<usize>,
    /// Instructions per basic block.
    max_insns_per_block: Option<usize>,
    /// Total instructions per entry.
    max_total_insns_per_entry: Option<usize>,
    /// Inlining depth for nested calls/jumps.
    max_inline_depth: Option<usize>,
    /// A replaced VM enter must cover at least this many VM instructions.
    min_vm_insns_replaced: Option<usize>,
    /// Recompiled size cap, in percent of the VM code it replaces.
    max_code_growth_percent: Option<usize>,
    /// Let partial lifts hand control back to the VM (default on; off = only
    /// fully native functions are patched).
    allow_vm_exits: Option<bool>,
    /// Include per-entry diagnostics in the report.
    collect_diagnostics: Option<bool>,
    /// Rebuild a directly runnable PE.
    rebuild_runnable_pe: Option<bool>,
}

impl DevirtConfigIn {
    fn apply(self, c: &mut BinaryDevirtConfig) {
        const fn clamp(v: usize, lo: usize, hi: usize) -> usize {
            if v < lo {
                lo
            } else if v > hi {
                hi
            } else {
                v
            }
        }
        if let Some(v) = self.max_entries {
            c.max_entries = clamp(v, 1, 100_000);
        }
        if let Some(v) = self.max_blocks_per_entry {
            c.max_blocks_per_entry = clamp(v, 1, 4_096);
        }
        if let Some(v) = self.max_insns_per_block {
            c.max_insns_per_block = clamp(v, 1, 100_000);
        }
        if let Some(v) = self.max_total_insns_per_entry {
            c.max_total_insns_per_entry = clamp(v, 1, 1_000_000);
        }
        if let Some(v) = self.max_inline_depth {
            c.max_inline_depth = clamp(v, 0, 100_000);
        }
        if let Some(v) = self.min_vm_insns_replaced {
            c.min_vm_insns_replaced = clamp(v, 0, 10_000);
        }
        if let Some(v) = self.max_code_growth_percent {
            c.max_code_growth_percent = clamp(v, 100, 1_000_000);
        }
        if let Some(v) = self.allow_vm_exits {
            c.allow_vm_exits = v;
        }
        if let Some(v) = self.collect_diagnostics {
            c.collect_diagnostics = v;
        }
        if let Some(v) = self.rebuild_runnable_pe {
            c.rebuild_runnable_pe = v;
        }
    }
}

/// Body of the devirt endpoint: the open document token plus optional lifter
/// budgets. `{ token }` alone stays valid (defaults).
#[derive(Deserialize)]
pub struct DevirtBody {
    token: String,
    #[serde(default)]
    config: Option<DevirtConfigIn>,
}

/// VM devirtualizer (hydradragonunicorn `vm_devirt`): finds the VM entries, lifts each
/// one symbolically, recompiles the verified ones into a `.devirt` section and patches
/// their call sites. The rebuilt PE opens as a new document; the lifter's report
/// (coverage, bailout reasons, patched sites) comes back with it as `devirt`.
pub async fn handle_devirt(
    State(app): State<Arc<AppState>>,
    Json(b): Json<DevirtBody>,
) -> Response {
    // budget controls
    let Some((name, data)) = doc(&b.token) else {
        return err(
            StatusCode::NOT_FOUND,
            "file is not open any more, open it again",
        );
    };
    if !data.starts_with(b"MZ") {
        return err(
            StatusCode::BAD_REQUEST,
            "the devirtualizer works on PE files only",
        );
    }
    let started = std::time::Instant::now();
    let mut cfg = BinaryDevirtConfig::default();
    if let Some(o) = b.config {
        o.apply(&mut cfg);
    }
    let budget = format!(
        "growth<={}% blocks<={} insns/block<={} total<={} depth<={} min_vm_insns>={} exits={}",
        cfg.max_code_growth_percent,
        cfg.max_blocks_per_entry,
        cfg.max_insns_per_block,
        cfg.max_total_insns_per_entry,
        cfg.max_inline_depth,
        cfg.min_vm_insns_replaced,
        if cfg.allow_vm_exits { "on" } else { "off" },
    );
    let budget_in_thread = budget.clone();
    type DevirtOut = Result<(Vec<u8>, serde_json::Value), String>;
    let (tx, rx) = tokio::sync::oneshot::channel::<DevirtOut>();
    // Deep symbolic expressions recurse: the same big stack as the emulator thread.
    let spawned = std::thread::Builder::new()
        .name("alyzer-devirt".into())
        .stack_size(256 * 1024 * 1024)
        .spawn(move || {
            let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || -> DevirtOut {
                use hydradragonunicorn::unpacker::vm_devirt::devirtualize_pe_bytes;
                let (rebuilt, report) = devirtualize_pe_bytes(&data, cfg)
                    .map_err(|e| format!("devirtualization failed: {e}"))?;
                let mut report = serde_json::to_value(&report).map_err(|e| e.to_string())?;
                if let serde_json::Value::Object(map) = &mut report {
                    map.insert("budget".into(), serde_json::json!(budget_in_thread));
                }
                Ok((rebuilt, report))
            }))
            .unwrap_or_else(|_| Err("the devirtualizer crashed on this file".into()));
            let _ = tx.send(r);
        });
    if let Err(e) = spawned {
        return err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    }
    let (rebuilt, report) = match tokio::time::timeout(DEVIRT_TIMEOUT, rx).await {
        Ok(Ok(Ok(v))) => v,
        Ok(Ok(Err(e))) => return err(StatusCode::BAD_REQUEST, e),
        Ok(Err(_)) => {
            return err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "the devirtualizer thread ended without an answer",
            );
        }
        Err(_) => {
            return err(
                StatusCode::GATEWAY_TIMEOUT,
                format!("no result after {} min", DEVIRT_TIMEOUT.as_secs() / 60),
            );
        }
    };
    let ms = started.elapsed().as_millis();
    let devirtualized = report["devirtualized_total"].as_u64().unwrap_or(0);
    if devirtualized == 0 || rebuilt.is_empty() {
        // Nothing recompiled: no new document, but the report says what was found and why
        // each entry bailed out.
        return Json(serde_json::json!({
            "ok": false,
            "message": format!("No VM entry devirtualized ({ms} ms). {budget}"),  // clone before move
            "devirt": report,
        }))
        .into_response();
    }
    let resp = open_doc(
        &app,
        format!("{name}.devirt.bin"),
        format!("{name} › devirtualized ({devirtualized} entries, {ms} ms)"),
        rebuilt,
        0,
    )
    .await;
    // Add the lifter report to the document JSON open_doc built.
    let (parts, body) = resp.into_parts();
    let Ok(bytes) = axum::body::to_bytes(body, usize::MAX).await else {
        return err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "could not build the response",
        );
    };
    match serde_json::from_slice::<serde_json::Value>(&bytes) {
        Ok(mut v) if parts.status.is_success() => {
            v["devirt"] = report;
            v["devirt_ms"] = serde_json::json!(ms);
            Json(v).into_response()
        }
        _ => Response::from_parts(parts, axum::body::Body::from(bytes)),
    }
}

#[derive(Deserialize)]
pub struct SearchQuery {
    token: String,
    /// Hex bytes to find, e.g. "4d5a90" (the page turns ASCII / UTF-16 text into hex).
    pattern: String,
    #[serde(default)]
    from: u64,
    /// true: search backwards from `from` (exclusive).
    #[serde(default)]
    back: bool,
}

/// Searches the open file for a byte pattern (`pattern`, hex), forward from `from` or
/// backward with `back=true`. Returns the offset of the match.
pub async fn handle_search(Query(q): Query<SearchQuery>) -> Response {
    let Some((_, data)) = doc(&q.token) else {
        return err(
            StatusCode::NOT_FOUND,
            "file is not open any more, open it again",
        );
    };
    let pat = match hex::decode(q.pattern.replace([' ', '-'], "")) {
        Ok(p) if !p.is_empty() && p.len() <= 4096 => p,
        _ => return err(StatusCode::BAD_REQUEST, "pattern must be 1..4096 hex bytes"),
    };
    let from = (q.from as usize).min(data.len());
    let found = tokio::task::spawn_blocking(move || find(&data, &pat, from, q.back))
        .await
        .ok()
        .flatten();
    Json(serde_json::json!({ "ok": true, "offset": found })).into_response()
}

fn find(data: &[u8], pat: &[u8], from: usize, back: bool) -> Option<usize> {
    if pat.len() > data.len() {
        return None;
    }
    let first = pat[0];
    if back {
        let mut i = from.min(data.len() - pat.len() + 1);
        while i > 0 {
            i -= 1;
            if data[i] == first && &data[i..i + pat.len()] == pat {
                return Some(i);
            }
        }
        None
    } else {
        let last_start = data.len() - pat.len();
        let mut i = from;
        while i <= last_start {
            match data[i..=last_start].iter().position(|&b| b == first) {
                Some(p) => {
                    let j = i + p;
                    if &data[j..j + pat.len()] == pat {
                        return Some(j);
                    }
                    i = j + 1;
                }
                None => return None,
            }
        }
        None
    }
}

#[derive(Deserialize)]
pub struct StringsQuery {
    token: String,
    #[serde(default)]
    min: usize,
    /// Case-insensitive filter.
    #[serde(default)]
    q: String,
    /// 1: leave out the strings in the string whitelist (strings of files with a human
    /// clean verdict), so only the unknown ones are listed.
    #[serde(default)]
    unknown: u8,
}

/// Every ASCII and UTF-16LE string (with its file offset), like the Strings page of
/// the Pascal VirusKovAlyzer. At most 50,000 entries. Strings in the string whitelist
/// of this file's type (every string of the files of that type with a human clean
/// verdict, see `string_wl`; `file_type` names the type) are marked `"k": 1`, or left
/// out with `unknown=1` (`hidden` counts them); `whitelist` is its status.
pub async fn handle_strings(Query(q): Query<StringsQuery>) -> Response {
    let Some((_, data)) = doc(&q.token) else {
        return err(
            StatusCode::NOT_FOUND,
            "file is not open any more, open it again",
        );
    };
    let min = q.min.clamp(3, 64);
    let filter = q.q.to_lowercase();
    let only_unknown = q.unknown == 1;
    let (out, hidden, group) = tokio::task::spawn_blocking(move || {
        let group = crate::string_wl::file_type(&data);
        let (out, hidden) = extract_strings(
            &data,
            min,
            &filter,
            crate::string_wl::get().map(|w| (w.as_ref(), group.as_str())),
            only_unknown,
        );
        (out, hidden, group)
    })
    .await
    .unwrap_or_default();
    let truncated = out.len() >= MAX_STRINGS;
    Json(serde_json::json!({
        "ok": true, "strings": out, "truncated": truncated, "hidden": hidden,
        // The whitelist of this file type is used (`string_wl::file_type`).
        "file_type": group,
        "whitelist": crate::string_wl::get().map(|w| w.status()),
    }))
    .into_response()
}

fn printable(b: u8) -> bool {
    (0x20..0x7f).contains(&b) || b == b'\t'
}

/// Calls `f(offset, "A" | "W", text)` for every ASCII string, then every UTF-16LE
/// string (both alignments), of at least `min` characters, until `f` returns false.
/// Shared by the Strings page and the string whitelist, so both see the same strings.
pub(crate) fn each_string(
    data: &[u8],
    min: usize,
    mut f: impl FnMut(usize, &'static str, &str) -> bool,
) {
    // ASCII (printable bytes only, so always valid UTF-8)
    let mut start = None;
    for (i, &b) in data.iter().enumerate() {
        if printable(b) {
            start.get_or_insert(i);
        } else if let Some(s) = start.take() {
            if i - s >= min && !f(s, "A", std::str::from_utf8(&data[s..i]).unwrap_or_default()) {
                return;
            }
        }
    }
    if let Some(s) = start {
        if data.len() - s >= min && !f(s, "A", std::str::from_utf8(&data[s..]).unwrap_or_default())
        {
            return;
        }
    }
    // UTF-16LE, both alignments
    for align in 0..2usize {
        let mut i = align;
        let mut run_start: Option<usize> = None;
        let mut buf = String::new();
        while i + 1 < data.len() {
            let (lo, hi) = (data[i], data[i + 1]);
            if hi == 0 && printable(lo) {
                run_start.get_or_insert(i);
                buf.push(lo as char);
            } else {
                if let Some(s) = run_start.take() {
                    if buf.len() >= min && !f(s, "W", &buf) {
                        return;
                    }
                }
                buf.clear();
            }
            i += 2;
        }
        if let Some(s) = run_start {
            if buf.len() >= min && !f(s, "W", &buf) {
                return;
            }
        }
    }
}

/// Strings looked up in the whitelist together (one disk pass per batch).
const WL_BATCH: usize = 65_536;

/// The Strings page rows (at most `MAX_STRINGS`, by offset) and how many whitelisted
/// strings were left out.
fn extract_strings(
    data: &[u8],
    min: usize,
    filter: &str,
    wl: Option<(&crate::string_wl::StringWhitelist, &str)>,
    only_unknown: bool,
) -> (Vec<serde_json::Value>, u64) {
    let mut out = Vec::new();
    let mut hidden = 0u64;
    let mut batch: Vec<(usize, &'static str, String)> = Vec::new();
    let flush = |batch: &mut Vec<(usize, &'static str, String)>,
                 out: &mut Vec<serde_json::Value>,
                 hidden: &mut u64| {
        let known = match wl {
            Some((w, group)) => w.contains_many(
                group,
                &batch.iter().map(|(_, _, s)| s.as_str()).collect::<Vec<_>>(),
            ),
            None => vec![false; batch.len()],
        };
        for ((off, enc, s), k) in batch.drain(..).zip(known) {
            if out.len() >= MAX_STRINGS {
                break;
            }
            if k && only_unknown {
                *hidden += 1;
                continue;
            }
            let mut v = serde_json::json!({ "o": off, "e": enc, "s": s.chars().take(512).collect::<String>() });
            if k {
                v["k"] = serde_json::json!(1);
            }
            out.push(v);
        }
    };
    each_string(data, min, |off, enc, s| {
        if filter.is_empty() || s.to_lowercase().contains(filter) {
            batch.push((off, enc, s.to_string()));
            if batch.len() >= WL_BATCH {
                flush(&mut batch, &mut out, &mut hidden);
            }
        }
        out.len() < MAX_STRINGS
    });
    flush(&mut batch, &mut out, &mut hidden);
    out.sort_by_key(|v| v["o"].as_u64().unwrap_or(0));
    (out, hidden)
}

#[derive(Deserialize)]
pub struct SaveBody {
    token: String,
    /// [offset, "hex bytes"] pairs from the hex editor.
    patches: Vec<(u64, String)>,
    /// Open the saved copy right away (returns its report like /open).
    #[serde(default)]
    open: bool,
}

/// Writes a patched COPY to `alyzer_edited/` next to the server (never the original)
/// and returns its path and SHA-256.
pub async fn handle_save(State(app): State<Arc<AppState>>, Json(b): Json<SaveBody>) -> Response {
    let Some((name, data)) = doc(&b.token) else {
        return err(
            StatusCode::NOT_FOUND,
            "file is not open any more, open it again",
        );
    };
    let mut out = data.as_ref().clone();
    for (off, hx) in &b.patches {
        let bytes = match hex::decode(hx) {
            Ok(v) => v,
            Err(_) => return err(StatusCode::BAD_REQUEST, format!("bad hex at offset {off}")),
        };
        let off = *off as usize;
        if off.checked_add(bytes.len()).map_or(true, |e| e > out.len()) {
            return err(
                StatusCode::BAD_REQUEST,
                format!("patch at {off} is past the end of the file"),
            );
        }
        out[off..off + bytes.len()].copy_from_slice(&bytes);
    }
    let sha = sha256_hex(&out);
    let dir = crate::config::app_dir().join("alyzer_edited");
    if let Err(e) = std::fs::create_dir_all(&dir) {
        return err(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("{}: {e}", dir.display()),
        );
    }
    let safe: String = name
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || ".-_".contains(c) {
                c
            } else {
                '_'
            }
        })
        .take(120)
        .collect();
    let path = dir.join(format!("{}_{}.patched", &sha[..12], safe));
    if let Err(e) = std::fs::write(&path, &out) {
        return err(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("{}: {e}", path.display()),
        );
    }
    if b.open {
        return open_doc(
            &app,
            format!("{safe}.patched"),
            path.display().to_string(),
            out,
            0,
        )
        .await;
    }
    Json(serde_json::json!({ "ok": true, "path": path.display().to_string(), "sha256": sha, "size": out.len() })).into_response()
}

#[derive(Deserialize)]
pub struct TokenBody {
    token: String,
}

/// File name for a saved / downloaded copy: the open file's name made safe, prefixed
/// with the start of its SHA-256 so two copies never overwrite each other. Executable
/// extensions get `.bin` appended, so a double click on an unpacked sample (or a
/// member taken out of an archive) cannot run it.
fn export_name(name: &str, sha: &str) -> String {
    let safe: String = name
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || ".-_".contains(c) {
                c
            } else {
                '_'
            }
        })
        .take(120)
        .collect();
    let lower = safe.to_ascii_lowercase();
    const RUNNABLE: &[&str] = &[
        ".exe", ".dll", ".scr", ".sys", ".com", ".cpl", ".ocx", ".msi", ".bat", ".cmd", ".ps1",
        ".vbs", ".js", ".jse", ".wsf", ".hta", ".lnk", ".jar",
    ];
    let tail = if RUNNABLE.iter().any(|e| lower.ends_with(e)) {
        ".bin"
    } else {
        ""
    };
    format!("{}_{safe}{tail}", &sha[..12.min(sha.len())])
}

/// "Save copy": writes the open file as it is now - an Unicorn memory image, a member
/// extracted from an archive, a decoded stream - to `alyzer_saved/` next to the
/// server. Until now such files lived only in memory (only hex edits could be saved).
pub async fn handle_export(Json(b): Json<TokenBody>) -> Response {
    let Some((name, data)) = doc(&b.token) else {
        return err(
            StatusCode::NOT_FOUND,
            "file is not open any more, open it again",
        );
    };
    let sha = sha256_hex(&data);
    let dir = crate::config::app_dir().join("alyzer_saved");
    if let Err(e) = std::fs::create_dir_all(&dir) {
        return err(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("{}: {e}", dir.display()),
        );
    }
    let path = dir.join(export_name(&name, &sha));
    if !path.exists() {
        if let Err(e) = std::fs::write(&path, data.as_slice()) {
            return err(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("{}: {e}", path.display()),
            );
        }
    }
    Json(serde_json::json!({ "ok": true, "path": path.display().to_string(), "sha256": sha, "size": data.len() })).into_response()
}

/// "Download": the open file as a browser download (same name as `handle_export`).
pub async fn handle_download(Query(q): Query<TokenQuery>) -> Response {
    let Some((name, data)) = doc(&q.token) else {
        return err(
            StatusCode::NOT_FOUND,
            "file is not open any more, open it again",
        );
    };
    let file = export_name(&name, &sha256_hex(&data));
    (
        [
            (header::CONTENT_TYPE, "application/octet-stream".to_string()),
            (header::CACHE_CONTROL, "no-store".to_string()),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"{file}\""),
            ),
        ],
        data.as_ref().clone(),
    )
        .into_response()
}

/// Scans the open file with the engine now (nothing is kept, the verdict cache and
/// telemetry are not touched) and returns verdict, threat, engines and signer. Same
/// verdict as a live scan: analyst TLSH / imphash signatures, the TLSH blacklist and
/// the smart whitelist are applied too (the analyst ClamAV / HydraDragonSig / YARA
/// signatures and signer rules are part of the engine scan itself).
pub async fn handle_scan(State(app): State<Arc<AppState>>, Json(b): Json<TokenBody>) -> Response {
    let Some((name, data)) = doc(&b.token) else {
        return err(
            StatusCode::NOT_FOUND,
            "file is not open any more, open it again",
        );
    };
    let eng = Arc::clone(&app.engine);
    let ti = Arc::clone(&app.threat_intel);
    let res = tokio::task::spawn_blocking(move || {
        let sha = hex::encode_upper(Sha256::digest(data.as_slice()));
        let r = eng.scan_blocking_opts(&data, &name, &sha, false, |res| {
            crate::scan_server::apply_threat_intel(&ti, &data, &name, res);
        });
        (
            r,
            explain_json(
                &eng.explain_matches(&data, &name, MAX_EXPLAIN_RANGES),
                &data,
            ),
        )
    })
    .await;
    match res {
        Ok((Ok(r), matches)) => Json(serde_json::json!({
            // Why: every signature that matched, with its definition and the bytes.
            "matches": matches,
            "ok": true, "verdict": r.verdict, "threat": r.threat, "detail": r.detail,
            "score": r.score, "ms": r.scan_ms, "signer": r.signer,
            // What the engine itself pulled out: archive members, Unicorn-unpacked PE,
            // overlay, stripped buffers, each with its own verdict.
            "extracted_objects": r.extracted_objects,
            "detections": r.detections,
        }))
        .into_response(),
        Ok((Err(e), _)) => err(StatusCode::SERVICE_UNAVAILABLE, e),
        Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

/// Byte ranges shown per match, and bytes shown per range (plus context each side).
const MAX_EXPLAIN_RANGES: usize = 16;
const EXPLAIN_BYTES: usize = 64;
const EXPLAIN_CONTEXT: usize = 16;

/// `MatchExplain` list as JSON, each range with the matched bytes (hex + ASCII, at most
/// `EXPLAIN_BYTES`) and a little context before and after.
fn explain_json(
    list: &[openedr_static::engine::MatchExplain],
    data: &[u8],
) -> Vec<serde_json::Value> {
    let ascii = |b: &[u8]| {
        b.iter()
            .map(|&c| {
                if (0x20..0x7f).contains(&c) {
                    c as char
                } else {
                    '.'
                }
            })
            .collect::<String>()
    };
    list.iter()
        .map(|m| {
            let ranges: Vec<serde_json::Value> = m
                .ranges
                .iter()
                .filter(|(s, e)| s < e && *e <= data.len())
                .map(|&(s, e)| {
                    let shown = &data[s..e.min(s + EXPLAIN_BYTES)];
                    let before = &data[s.saturating_sub(EXPLAIN_CONTEXT)..s];
                    let after = &data[e..(e + EXPLAIN_CONTEXT).min(data.len())];
                    serde_json::json!({
                        "start": s, "end": e, "len": e - s,
                        "hex": hex::encode_upper(shown), "ascii": ascii(shown), "truncated": e - s > EXPLAIN_BYTES,
                        "before": ascii(before), "after": ascii(after),
                    })
                })
                .collect();
            let mut v = serde_json::to_value(m).unwrap_or_default();
            v["ranges"] = serde_json::Value::Array(ranges);
            v
        })
        .collect()
}

/// Currently open files (for the page's "recent" list).
pub async fn handle_list() -> impl IntoResponse {
    let g = docs().lock().unwrap();
    Json(serde_json::json!({
        "ok": true,
        "open": g.iter().rev().map(|d| serde_json::json!({ "token": d.token, "name": d.name, "source": d.source, "size": d.data.len() })).collect::<Vec<_>>(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(token: &str, source: &str, data: &[u8]) -> Doc {
        Doc {
            token: token.into(),
            name: String::new(),
            source: source.into(),
            data: Arc::new(data.to_vec()),
        }
    }

    #[test]
    fn open_files_reopen_replaces_and_least_recently_used_goes() {
        let mut g = VecDeque::new();
        add_doc(&mut g, d("a1", "a", b"A"));
        add_doc(&mut g, d("a2", "a", b"A"));
        assert_eq!(g.len(), 1, "same file opened again replaces the old copy");
        add_doc(&mut g, d("b", "a", b"B"));
        assert_eq!(g.len(), 2, "same path, new content: both stay");
        for i in 0..MAX_DOCS + 3 {
            add_doc(&mut g, d(&format!("x{i}"), &format!("x{i}"), b"x"));
        }
        assert_eq!(g.len(), MAX_DOCS);
        assert_eq!(g.back().unwrap().token, format!("x{}", MAX_DOCS + 2));
    }

    #[test]
    fn explain_shows_matched_bytes_with_context() {
        let data = b"....hello EVILCODE world....";
        let m = openedr_static::engine::MatchExplain {
            engine: "ClamAV",
            rule: "Win.Test-1".into(),
            kind: "Extended".into(),
            score: 1.0,
            source: Some("db/test.ndb".into()),
            line: Some(3),
            definition: Some("Win.Test-1:0:*:4556494c434f4445".into()),
            object_path: Some("x".into()),
            view: Some("Raw".into()),
            evidence: vec![],
            ranges: vec![(10, 18), (5, 999)],
        };
        let v = explain_json(&[m], data);
        let r = v[0]["ranges"].as_array().unwrap();
        assert_eq!(r.len(), 1, "out-of-file range dropped");
        assert_eq!(r[0]["ascii"], "EVILCODE");
        assert_eq!(r[0]["hex"], "4556494C434F4445");
        assert_eq!(r[0]["after"], " world....");
        assert_eq!(v[0]["definition"], "Win.Test-1:0:*:4556494c434f4445");
    }

    #[test]
    fn find_forward_and_back() {
        let d = b"abcMZxxMZyy";
        assert_eq!(find(d, b"MZ", 0, false), Some(3));
        assert_eq!(find(d, b"MZ", 4, false), Some(7));
        assert_eq!(find(d, b"MZ", 11, true), Some(7));
        assert_eq!(find(d, b"MZ", 7, true), Some(3));
        assert_eq!(find(d, b"zz", 0, false), None);
        assert_eq!(find(d, b"yy", 0, false), Some(9));
    }

    #[test]
    fn strings_ascii_and_wide() {
        let mut d = b"\x00\x01hello world\x00\x02".to_vec();
        d.extend_from_slice(&[b'W', 0, b'i', 0, b'd', 0, b'e', 0, b'!', 0, 0, 0]);
        let (s, _) = extract_strings(&d, 4, "", None, false);
        let texts: Vec<_> = s
            .iter()
            .map(|v| {
                (
                    v["e"].as_str().unwrap().to_string(),
                    v["s"].as_str().unwrap().to_string(),
                )
            })
            .collect();
        assert!(texts.contains(&("A".into(), "hello world".into())));
        assert!(texts.contains(&("W".into(), "Wide!".into())));
        assert_eq!(extract_strings(&d, 4, "world", None, false).0.len(), 1);
    }

    #[test]
    fn unpack_config_defaults_and_clamps() {
        let d = UnpackConfigIn::default().resolve();
        assert_eq!(d.timeout_secs, UNPACK_TIMEOUT_SECS);
        assert_eq!(d.max_instructions, 0);
        assert!(!d.map_on_fault && !d.ignore_end_addr);
        assert!(d.write_execute.is_none() && d.section_hopping.is_none());
        assert_eq!(
            d.describe(false, true, true),
            "time<=30s insns<=unlimited trace=off wx=stop hopping=stop map_faults=off end=profile"
        );
        let c: UnpackConfigIn = serde_json::from_str(
            r#"{"timeout_secs":0,"max_instructions":99999999999,"trace_mode":true,
                "write_execute":false,"section_hopping":false,"map_on_fault":true,
                "ignore_end_addr":true}"#,
        )
        .unwrap();
        let r = c.resolve();
        assert_eq!(r.timeout_secs, 1);
        assert_eq!(r.max_instructions, UNPACK_MAX_INSNS);
        assert_eq!(r.trace_mode, Some(true));
        assert_eq!(r.write_execute, Some(false));
        assert_eq!(r.section_hopping, Some(false));
        assert!(r.map_on_fault && r.ignore_end_addr);
        assert_eq!(
            r.describe(true, false, false),
            "time<=1s insns<=1000000000 trace=on wx=continue hopping=continue map_faults=on end=unbounded"
        );
        let b: UnpackBody = serde_json::from_str(r#"{"token":"abc"}"#).unwrap();
        assert!(b.config.is_none());
        assert!(serde_json::from_str::<UnpackConfigIn>(r#"{"nope":1}"#).is_err());
    }

    #[test]
    fn whitelisted_strings_are_marked_or_left_out() {
        let dir = std::env::temp_dir().join(format!("alyzer_swl_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let wl = crate::string_wl::StringWhitelist::new(dir.clone());
        let clean = b"\x00kernel32.dll\x00".to_vec();
        wl.sync(&["C".to_string()].into_iter().collect(), &|_| {
            Some(clean.clone())
        });
        let mut d = b"\x00kernel32.dll\x00evil-payload\x00\x01\x01\x01".to_vec();
        d.extend_from_slice(&[
            b'k', 0, b'e', 0, b'r', 0, b'n', 0, b'e', 0, b'l', 0, b'3', 0, b'2', 0, b'.', 0, b'd',
            0, b'l', 0, b'l', 0, 0, 0,
        ]);
        let g = crate::string_wl::file_type(&d);
        assert_eq!(
            g,
            crate::string_wl::file_type(&clean),
            "same type as the clean file"
        );
        let (all, hidden) = extract_strings(&d, 4, "", Some((&wl, g.as_str())), false);
        let k: Vec<(String, bool)> = all
            .iter()
            .map(|v| (v["s"].as_str().unwrap().to_string(), v.get("k").is_some()))
            .collect();
        assert_eq!(
            k,
            [
                ("kernel32.dll".into(), true),
                ("evil-payload".into(), false),
                ("kernel32.dll".into(), true)
            ]
        );
        assert_eq!(hidden, 0);
        let (unknown, hidden) = extract_strings(&d, 4, "", Some((&wl, g.as_str())), true);
        assert_eq!(unknown.len(), 1);
        assert_eq!(unknown[0]["s"], "evil-payload");
        assert_eq!(hidden, 2, "ASCII and UTF-16 copies");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
