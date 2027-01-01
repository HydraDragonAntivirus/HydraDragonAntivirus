//! The scanner: deep recursive probing of IPs discovered from the HydraDragon
//! blacklists, with BinaryFuse32 lookups and the URL machine learning model.

use crate::filters::FilterSet;
use crate::iputil::{extract_ipv4, extract_ipv6, extract_urls, is_public_ip, normalize_url};
use crate::report::{Entry, Reporter, Status};
use crate::seeds::{cat, cat_names, Interner};
use crate::settings::Settings;
use crate::urlml::UrlModel;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub struct ScanOptions {
    pub max_threads: usize,
    pub time_limit: Duration,
    pub fraction: f64,
    pub prioritize: bool,
    pub randomize: bool,
    pub url_ml: bool,
    pub url_ml_threshold: f32,
    pub url_ml_download_threshold: f32,
    pub js_ml_threshold: f32,
    pub skip_whitelisted: bool,
    pub flush_every: usize,
    pub dry_run: bool,
    pub quiet: bool,
    pub max_discover: usize,
}

pub struct WorkItem {
    pub ip: IpAddr,
    pub cats: u16,
    pub refs: crate::seeds::Refs,
    pub parent_text: Option<Arc<String>>,
}

pub struct ScanState {
    pub settings: Settings,
    pub filters: FilterSet,
    pub model: Option<UrlModel>,
    pub interner: Mutex<Interner>,
    pub results: Mutex<HashMap<IpAddr, Entry>>,
    pub reporter: Mutex<Reporter>,
    pub queued: Mutex<HashSet<IpAddr>>,
    pub pending: AtomicUsize,
    pub stop: AtomicBool,
    pub discovered: AtomicUsize,
    pub scanned: AtomicUsize,
    pub downloaded: AtomicUsize,
    pub samples: crate::samples::SampleStore,
    pub webhooks: crate::webhooks::WebhookLog,
    pub js_model: Option<crate::jsml::JsModel>,
    pub cloud: Option<std::sync::Arc<crate::cloud::CloudClient>>,
    pub uploaded: AtomicUsize,
    pub webhook_hits: AtomicUsize,
    pub started: Instant,
    pub opts: ScanOptions,
    pub tx: Mutex<Option<crossbeam_channel::Sender<WorkItem>>>,
}

/// Render the Python-style `{placeholder}` comment templates without panics.
pub fn render_template(
    template: &str,
    ip: &str,
    discovered_url: &str,
    verdict: &str,
    status: &str,
    similarity: f64,
    err: &str,
) -> String {
    let mut out = String::with_capacity(template.len() + 64);
    let b: Vec<char> = template.chars().collect();
    let mut i = 0;
    while i < b.len() {
        if b[i] == '{' {
            if let Some(end) = b[i..].iter().position(|c| *c == '}') {
                let key: String = b[i + 1..i + end].iter().collect();
                let key = key.trim().to_string();
                let (name, fmt) = match key.split_once(':') {
                    Some((n, f)) => (n.trim().to_string(), Some(f.trim().to_string())),
                    None => (key.clone(), None),
                };
                let rendered = match name.as_str() {
                    "ip" => ip.to_string(),
                    "discovered_url" => discovered_url.to_string(),
                    "verdict" => verdict.to_string(),
                    "status" => status.to_string(),
                    "err" => err.to_string(),
                    "similarity" => match fmt.as_deref() {
                        Some(f) if f.ends_with('f') => {
                            let prec = f
                                .trim_end_matches('f')
                                .trim_start_matches('.')
                                .parse::<usize>()
                                .unwrap_or(2);
                            format!("{:.*}", prec, similarity)
                        }
                        _ => format!("{similarity}"),
                    },
                    _ => String::new(),
                };
                out.push_str(&rendered);
                i += end + 1;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    out
}

/// Send a stored sample to the VirusKov cloud (best effort, never fatal).
fn upload_to_cloud(
    state: &Arc<ScanState>,
    saved: &crate::samples::SavedSample,
    meta: &crate::samples::SampleMeta,
    body: &[u8],
) {
    let Some(cloud) = state.cloud.as_ref() else {
        return;
    };
    if !cloud.is_enabled() {
        return;
    }
    match cloud.upload_sample(
        &saved.sha256,
        &meta.file_name,
        &meta.verdict,
        &meta.source_ip,
        body,
    ) {
        Ok(v) => {
            state.uploaded.fetch_add(1, Ordering::Relaxed);
            eprintln!(
                "[cloud] uploaded {} -> {}",
                crate::samples::short_hash(&saved.sha256),
                v.to_string().chars().take(160).collect::<String>()
            );
        }
        Err(e) => eprintln!("[cloud] upload failed for {}: {e}", crate::samples::short_hash(&saved.sha256)),
    }
}

/// Static assets that every normal site loads: a script/styles/font/image
/// link is not a malware payload on its own.
fn is_benign_web_asset(url: &str) -> bool {
    let tail = url
        .split(['?', '#'])
        .next()
        .unwrap_or(url)
        .to_ascii_lowercase();
    matches!(
        tail.rsplit('.').next(),
        Some("css" | "png" | "jpg" | "jpeg" | "gif" | "svg" | "ico" | "woff" | "woff2" | "ttf" | "map")
    )
}

/// URLhaus-style tags for a URL: the file extension plus our verdict words.
fn tags_from_url(url: &str, verdict: &str) -> String {
    let mut tags: Vec<String> = Vec::new();
    let lower = url.to_ascii_lowercase();
    let tail = lower.split(['?', '#']).next().unwrap_or(&lower);
    if let Some(ext) = tail.rsplit('/').next().and_then(|f| f.rsplit_once('.').map(|(_, e)| e)) {
        if ext.len() <= 6 && ext.chars().all(|c| c.is_ascii_alphanumeric()) {
            tags.push(ext.to_string());
        }
    }
    for v in verdict.split(',') {
        let v = v.trim().to_ascii_lowercase();
        if !v.is_empty() && !tags.contains(&v) {
            tags.push(v);
        }
    }
    tags.push("hydradragon".to_string());
    tags.join(",")
}

/// Last path segment of a URL, used as the URLhaus `filename` column.
fn file_name_of(url: &str) -> String {
    let tail = url.split(['?', '#']).next().unwrap_or(url);
    tail.rsplit('/').next().unwrap_or("").to_string()
}

/// Word-shingle Jaccard similarity in percent (0..100). Replaces the Python
/// `difflib` helper that was computed on every page but never filled in.
pub fn similarity_percent(a: &str, b: &str) -> f64 {
    fn shingles(s: &str) -> HashSet<u64> {
        let words: Vec<&str> = s.split_whitespace().take(4000).collect();
        let mut set = HashSet::new();
        for w in words.windows(4) {
            let mut h: u64 = 0xcbf29ce484222325;
            for t in w {
                for byte in t.bytes() {
                    h ^= byte as u64;
                    h = h.wrapping_mul(0x100000001b3);
                }
                h ^= 0xff;
                h = h.wrapping_mul(0x100000001b3);
            }
            set.insert(h);
        }
        set
    }
    if a.len() < 32 || b.len() < 32 {
        return 0.0;
    }
    let sa = shingles(a);
    let sb = shingles(b);
    if sa.is_empty() || sb.is_empty() {
        return 0.0;
    }
    let inter = sa.intersection(&sb).count() as f64;
    let union = sa.union(&sb).count() as f64;
    if union == 0.0 {
        0.0
    } else {
        (inter / union) * 100.0
    }
}

impl ScanState {
    pub fn new(
        settings: Settings,
        filters: FilterSet,
        model: Option<UrlModel>,
        reporter: Reporter,
        samples: crate::samples::SampleStore,
        webhooks: crate::webhooks::WebhookLog,
        js_model: Option<crate::jsml::JsModel>,
        cloud: Option<std::sync::Arc<crate::cloud::CloudClient>>,
        opts: ScanOptions,
    ) -> Arc<ScanState> {
        Arc::new(ScanState {
            settings,
            filters,
            model,
            interner: Mutex::new(Interner::new()),
            results: Mutex::new(HashMap::new()),
            reporter: Mutex::new(reporter),
            queued: Mutex::new(HashSet::new()),
            pending: AtomicUsize::new(0),
            stop: AtomicBool::new(false),
            discovered: AtomicUsize::new(0),
            scanned: AtomicUsize::new(0),
            downloaded: AtomicUsize::new(0),
            webhook_hits: AtomicUsize::new(0),
            uploaded: AtomicUsize::new(0),
            samples,
            webhooks,
            js_model,
            cloud,
            started: Instant::now(),
            opts,
            tx: Mutex::new(None),
        })
    }

    fn should_stop(&self) -> bool {
        self.stop.load(Ordering::Relaxed)
            || self.started.elapsed() > self.opts.time_limit
    }

    /// Push a work item if the IP was not queued before.
    fn enqueue(&self, item: WorkItem) {
        let ip = item.ip;
        {
            let mut q = self.queued.lock().unwrap();
            if !q.insert(ip) {
                return;
            }
        }
        let tx = self.tx.lock().unwrap().clone();
        if let Some(tx) = tx {
            self.pending.fetch_add(1, Ordering::SeqCst);
            if tx.send_timeout(item, Duration::from_millis(500)).is_err() {
                self.pending.fetch_sub(1, Ordering::SeqCst);
            }
        }
    }
}

/// Read at most `limit` bytes from a ureq response reader.
fn read_limited(reader: impl std::io::Read, limit: usize) -> Vec<u8> {
    use std::io::Read;
    let mut buf = Vec::with_capacity(8192);
    let mut handle = reader.take(limit as u64);
    let _ = handle.read_to_end(&mut buf);
    buf
}

fn build_agent(settings: &Settings) -> ureq::Agent {
    let total = settings.RequestTimeout.max(1.0);
    let connect = (total / 3.0).clamp(0.5, 3.0);
    ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs_f64(connect))
        .timeout_read(Duration::from_secs_f64(total))
        .timeout_write(Duration::from_secs_f64(total))
        .redirects(5)
        .user_agent("HydraDragonAntivirusSearchEngine/0.2 (Rust CLI)")
        .build()
}

/// The probe URL for an IP (IPv6 needs brackets).
pub fn probe_url(ip: &IpAddr) -> String {
    match ip {
        IpAddr::V4(v) => format!("http://{v}"),
        IpAddr::V6(v) => format!("http://[{v}]"),
    }
}

/// Classify the HTTP status code into the bucket status the reporter uses.
fn status_from_code(settings: &Settings, code: u16) -> Status {
    let c = code.to_string();
    if settings.potentially_up_codes().contains(&c) {
        Status::PotentiallyUp
    } else if settings.potentially_down_codes().contains(&c) {
        Status::PotentiallyDown
    } else {
        Status::Up
    }
}

fn record_result(state: &ScanState, ip: IpAddr) {
    let ip_str = ip.to_string();
    let entry = {
        let results = state.results.lock().unwrap();
        match results.get(&ip) {
            Some(e) => e.clone(),
            None => return,
        }
    };
    let interner = state.interner.lock().unwrap();
    let mut reporter = state.reporter.lock().unwrap();
    reporter.record(&ip_str, &entry, &interner);
}

fn process_item(state: &Arc<ScanState>, agent: &ureq::Agent, item: WorkItem) {
    let ip = item.ip;
    let ip_str = ip.to_string();

    // 1. merge the seed metadata into the result entry
    let already_processed = {
        let mut results = state.results.lock().unwrap();
        let e = results.entry(ip).or_insert_with(Entry::new);
        e.cats |= item.cats;
        for r in item.refs.slice() {
            if !e.refs.contains(r) && e.refs.len() < 8 {
                e.refs.push(*r);
            }
        }
        e.count += 1;
        let done = e.processed;
        if !done {
            e.processed = true;
        }
        done
    };
    if already_processed {
        record_result(state, ip);
        return;
    }
    if state.should_stop() {
        return;
    }

    let url = probe_url(&ip);
    let mut status: Status;
    let mut comment: String;
    let mut similarity = 0.0f64;
    let mut url_ml_best = 0.0f32;
    let mut ml_note = String::new();

    match agent.get(&url).call() {
        Ok(resp) | Err(ureq::Error::Status(_, resp)) => {
            let code = resp.status();
            let body = read_limited(resp.into_reader(), 2 * 1024 * 1024);

            // ZeroDay executable served straight from an IP address.
            if code == 200 && (body.starts_with(b"MZ") || body.starts_with(b"\x7fELF")) {
                let sig = if body.starts_with(b"MZ") { "MZ" } else { "ELF" };
                {
                    let mut results = state.results.lock().unwrap();
                    if let Some(e) = results.get_mut(&ip) {
                        e.cats |= cat::MALWARE;
                        e.status = Status::Up;
                        e.comment =
                            format!("ZeroDay Executable detected ({sig} signature) served at {url}");
                    }
                }
                record_result(state, ip);
                return;
            }

            let text = String::from_utf8_lossy(&body).to_string();

            // HTML similarity against the page that linked us here.
            if let Some(parent) = &item.parent_text {
                similarity = similarity_percent(parent, &text);
            }

            // 1b. Telegram / Discord / Slack / Teams webhook API endpoints
            let hooks = crate::webhooks::extract(&text);
            if !hooks.is_empty() {
                let mut names: Vec<String> = Vec::new();
                for h in &hooks {
                    state.webhooks.record(&ip_str, &url, h);
                    state.webhook_hits.fetch_add(1, Ordering::Relaxed);
                    let short = h.kind.short().to_string();
                    if !names.contains(&short) {
                        names.push(short);
                    }
                    if h.kind.is_exfil_endpoint() && names.len() <= 4 {
                        eprintln!(
                            "[webhook] {} on {}: {}",
                            h.kind.name(),
                            ip_str,
                            crate::webhooks::redact(&h.value)
                        );
                    }
                }
                {
                    let mut results = state.results.lock().unwrap();
                    if let Some(e) = results.get_mut(&ip) {
                        e.cats |= cat::WEBHOOK;
                    }
                }
                ml_note.push_str(&format!(" | webhook API: {}", names.join(",")));
            }

            // 2. discover new IPs (IPv4 + IPv6)
            let mut found: Vec<IpAddr> = extract_ipv4(&text);
            found.extend(extract_ipv6(&text));
            let self_ref_id = state
                .interner
                .lock()
                .unwrap()
                .intern(crate::seeds::SELF_REF);
            let mut seen_local: HashSet<IpAddr> = HashSet::new();
            for cand in found {
                if cand == ip || !is_public_ip(&cand) || !seen_local.insert(cand) {
                    continue;
                }
                let cand_str = cand.to_string();
                // Never probe (or report) something that is whitelisted.
                if state.opts.skip_whitelisted && state.filters.ip_is_whitelisted(&cand_str) {
                    continue;
                }
                if state.opts.max_discover > 0
                    && state.discovered.load(Ordering::Relaxed) >= state.opts.max_discover
                {
                    break;
                }
                let known = state.filters.ip_is_blacklisted(&cand_str);
                let cats = if known { cat::MALWARE } else { cat::HEURISTIC };
                {
                    let mut results = state.results.lock().unwrap();
                    let e = results.entry(cand).or_insert_with(Entry::new);
                    e.cats |= cats;
                    if !e.refs.contains(&self_ref_id) && e.refs.len() < 8 {
                        e.refs.push(self_ref_id);
                    }
                    if known && e.comment.is_empty() {
                        e.comment = format!(
                            "Known HydraDragon blacklist IP (binaryfuse32 hit), discovered on {ip_str}"
                        );
                    }
                }
                if known {
                    record_result(state, cand);
                    continue;
                }
                state.discovered.fetch_add(1, Ordering::Relaxed);
                state.enqueue(WorkItem {
                    ip: cand,
                    cats,
                    refs: crate::seeds::Refs::from_one(self_ref_id),
                    parent_text: Some(Arc::new(text.clone())),
                });
            }

            // 3. URL machine learning over every URL found in the page
            let mut flagged: Vec<(String, f32)> = Vec::new();
            if state.opts.url_ml {
                if let Some(model) = &state.model {
                    let mut best = 0.0f32;
                    let mut best_url: Option<String> = None;
                    let mut checked = 0usize;
                    let mut seen_urls: HashSet<String> = HashSet::new();
                    for u in extract_urls(&text) {
                        let norm = normalize_url(&u);
                        if !seen_urls.insert(norm.clone()) {
                            continue;
                        }
                        if state.filters.url_is_whitelisted(&norm) {
                            continue;
                        }
                        // Domain filters answer before the model has to.
                        if let Some(host) = crate::iputil::url_host(&norm) {
                            if state.filters.domain_is_whitelisted(&host) {
                                continue;
                            }
                            if state.filters.domain_is_blacklisted(&host) {
                                if 1.0f32 > best {
                                    best = 1.0;
                                    best_url = Some(u.clone());
                                }
                                flagged.push((u.clone(), 1.0));
                                continue;
                            }
                        }
                        checked += 1;
                        if checked > 400 {
                            break;
                        }
                        let p = model.probability(&norm);
                        if p >= state.opts.url_ml_threshold {
                            flagged.push((u.clone(), p));
                        }
                        if p > best {
                            best = p;
                            best_url = Some(u);
                        }
                    }
                    url_ml_best = best;
                    if let (true, Some(bu)) = (best >= state.opts.url_ml_threshold, best_url) {
                        {
                            let mut results = state.results.lock().unwrap();
                            if let Some(e) = results.get_mut(&ip) {
                                e.cats |= cat::URLML;
                                e.url_ml_score = best;
                            }
                        }
                        ml_note = format!(" | URL-ML {:.1}% malicious: {}", best * 100.0, bu);
                    }
                }
            }

            // 3b. collect the payloads of the flagged URLs (abuse.ch URLhaus)
            if !flagged.is_empty() {
                flagged.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
                let verdict = {
                    let results = state.results.lock().unwrap();
                    results
                        .get(&ip)
                        .map(|e| cat_names(e.cats).join(","))
                        .unwrap_or_default()
                };
                for (u, score) in flagged.iter().take(5) {
                    // Only high-confidence URLs become URLhaus rows / downloads:
                    // the model also scores ordinary CDN scripts fairly high.
                    if *score < state.opts.url_ml_download_threshold {
                        continue;
                    }
                    if is_benign_web_asset(u) {
                        continue;
                    }
                    let tags = tags_from_url(u, &verdict);
                    let mut saved_note = String::new();
                    if state.samples.enabled {
                        match agent.get(u).call() {
                            Ok(resp) | Err(ureq::Error::Status(_, resp)) => {
                                let status_txt = if (200..400).contains(&resp.status()) {
                                    "online"
                                } else {
                                    "offline"
                                };
                                let mime = resp
                                    .header("content-type")
                                    .unwrap_or("application/octet-stream")
                                    .to_string();
                                let body = read_limited(resp.into_reader(), 8 * 1024 * 1024);
                                if let Some(kind) = crate::samples::detect_kind(&body, u) {
                                    // Script payloads are judged by the JS model
                                    // (+ static deobfuscation), not by the URL score.
                                    let mut verdict_txt =
                                        format!("{verdict} (URL-ML {:.1}%)", score * 100.0);
                                    let mut accept = true;
                                    if kind == crate::samples::PayloadKind::Script {
                                        let src = String::from_utf8_lossy(&body).to_string();
                                        let a = crate::jsml::analyze(&src, state.js_model.as_ref());
                                        let p = a.best_probability;
                                        if state.js_model.is_some() {
                                            verdict_txt = format!(
                                                "{verdict} (JS-ML {:.1}%{})",
                                                p * 100.0,
                                                if a.deobfuscated { ", deobfuscated" } else { "" }
                                            );
                                            accept = p >= state.opts.js_ml_threshold as f32;
                                        }
                                        if a.deobfuscated {
                                            saved_note = format!(
                                                " | deobfuscated {} bytes ({} iterations)",
                                                a.deob_bytes, a.iterations
                                            );
                                        }
                                    }
                                    if accept {
                                    let meta = crate::samples::SampleMeta {
                                        url: u.clone(),
                                        source_ip: ip_str.clone(),
                                        verdict: verdict_txt.clone(),
                                        url_status: status_txt,
                                        tags: tags.clone(),
                                        threat: "malware_download",
                                        mime,
                                        file_name: file_name_of(u),
                                    };
                                    if let Some(s) = state.samples.save(&body, kind, &meta) {
                                        state
                                            .downloaded
                                            .fetch_add(1, Ordering::Relaxed);
                                        saved_note = format!(
                                            "{saved_note} | payload saved: {} ({} bytes, {})",
                                            crate::samples::short_hash(&s.sha256),
                                            s.size,
                                            kind.extension()
                                        );
                                        upload_to_cloud(state, &s, &meta, &body);
                                    }
                                    }
                                }
                                state.samples.record_url(u, status_txt, "malware_download", &tags);
                            }
                            Err(_) => {
                                state.samples.record_url(u, "offline", "malware_download", &tags);
                            }
                        }
                    } else {
                        state.samples.record_url(u, "unknown", "malware_download", &tags);
                    }
                    if *score >= state.opts.url_ml_threshold && !saved_note.is_empty() {
                        ml_note.push_str(&saved_note);
                    }
                }
            }

            // 4. status + comment template
            status = status_from_code(&state.settings, code);
            let verdict_bits = {
                let results = state.results.lock().unwrap();
                results.get(&ip).map(|e| e.cats).unwrap_or(item.cats)
            };
            let names = cat_names(verdict_bits);
            let verdict = if names.is_empty() {
                "Unknown".to_string()
            } else {
                names.join(",")
            };
            let template = if status == Status::Up && code == 200 {
                &state.settings.CommentTemplateZerodayStatus200
            } else if status == Status::Up {
                &state.settings.CommentTemplateZeroday
            } else {
                &state.settings.CommentTemplateNoZeroday
            };
            comment = render_template(
                template,
                &ip_str,
                &url,
                &verdict,
                &code.to_string(),
                similarity,
                "",
            );
            comment.push_str(&ml_note);
        }
        Err(ureq::Error::Transport(t)) => {
            status = Status::WinError;
            let kind = t.kind();
            comment = render_template(
                &state.settings.CommentTemplateNoZeroday,
                &ip_str,
                &url,
                &cat_names(item.cats).join(","),
                &format!("Error: {kind:?}"),
                0.0,
                &format!("{kind:?}"),
            );
        }
    }

    {
        let mut results = state.results.lock().unwrap();
        if let Some(e) = results.get_mut(&ip) {
            e.status = status;
            if !comment.is_empty() {
                e.comment = comment;
            }
            e.similarity = similarity;
            if url_ml_best > e.url_ml_score {
                e.url_ml_score = url_ml_best;
            }
        }
    }
    record_result(state, ip);

    let flush_every = state.opts.flush_every;
    if flush_every > 0 && state.scanned.load(Ordering::Relaxed) % flush_every == 0 {
        state.reporter.lock().unwrap().flush();
    }
}

fn worker(state: Arc<ScanState>, agent: ureq::Agent, rx: crossbeam_channel::Receiver<WorkItem>) {
    loop {
        if state.should_stop() {
            break;
        }
        match rx.recv_timeout(Duration::from_millis(700)) {
            Ok(item) => {
                process_item(&state, &agent, item);
                state.scanned.fetch_add(1, Ordering::Relaxed);
                state.pending.fetch_sub(1, Ordering::SeqCst);
            }
            Err(crossbeam_channel::RecvTimeoutError::Timeout) => {
                if state.pending.load(Ordering::SeqCst) == 0 {
                    break;
                }
            }
            Err(crossbeam_channel::RecvTimeoutError::Disconnected) => break,
        }
    }
}

/// Run a full scan over the loaded seeds. Returns a short text summary.
pub fn run_scan(state: Arc<ScanState>, seeds: Vec<crate::seeds::Seed>) -> String {
    let opts_threads = state.opts.max_threads.max(1);
    let (tx, rx) = crossbeam_channel::bounded::<WorkItem>(opts_threads * 8 + 64);
    *state.tx.lock().unwrap() = Some(tx.clone());

    // Order the seeds: probed (non-whitelist) first, most-referenced first,
    // then randomized inside equal-reference blocks (Python's
    // enqueue_seeds_with_priority).
    let mut seeds = seeds;
    let mut filtered: Vec<crate::seeds::Seed> = Vec::with_capacity(seeds.len());
    for s in seeds.drain(..) {
        if state.opts.skip_whitelisted && s.cats & cat::WHITELIST != 0 && s.cats.count_ones() == 1 {
            continue;
        }
        filtered.push(s);
    }
    if state.opts.prioritize {
        filtered.sort_by_key(|s| std::cmp::Reverse(s.refs.len()));
    }
    if state.opts.randomize {
        use rand::seq::SliceRandom;
        let mut rng = rand::thread_rng();
        filtered.shuffle(&mut rng);
        if state.opts.prioritize {
            filtered.sort_by_key(|s| std::cmp::Reverse(s.refs.len()));
        }
    }
    if state.opts.fraction < 1.0 {
        let keep = ((filtered.len() as f64) * state.opts.fraction.clamp(0.0, 1.0)).max(1.0) as usize;
        filtered.truncate(keep);
    }

    let total = filtered.len();
    if total == 0 {
        return "no seeds to scan".to_string();
    }

    let pbar = indicatif::ProgressBar::new(total as u64);
    pbar.set_style(
        indicatif::ProgressStyle::with_template(
            "{spinner:.green} [{elapsed_precise}] {pos}/{len} seeds | {msg}",
        )
        .unwrap()
        .progress_chars("=> "),
    );
    pbar.set_message("starting");

    // time limit supervisor
    {
        let state = state.clone();
        std::thread::spawn(move || {
            let limit = state.opts.time_limit;
            while !state.stop.load(Ordering::Relaxed) {
                if state.started.elapsed() >= limit {
                    eprintln!(
                        "[scan] time limit of {:.0}s reached - stopping workers",
                        limit.as_secs_f64()
                    );
                    state.stop.store(true, Ordering::SeqCst);
                    break;
                }
                std::thread::sleep(Duration::from_millis(250));
            }
        });
    }

    if state.opts.dry_run {
        // No network traffic at all: report what would be probed.
        for _ in filtered.iter().take(total) {
            pbar.inc(1);
        }
        pbar.finish_with_message("dry run finished");
        state.stop.store(true, Ordering::SeqCst);
        let _ = tx;
        return format!(
            "dry run: {total} seed(s) would be probed with {} thread(s); whitelist filter: {}, blacklist filter: {}",
            opts_threads,
            state.filters.ip_whitelist.is_some(),
            state.filters.ip_blacklist.is_some()
        );
    }

    let mut handles = Vec::new();
    for _ in 0..opts_threads.min(total.max(1)) {
        let state = state.clone();
        let rx = rx.clone();
        let agent = build_agent(&state.settings);
        handles.push(std::thread::spawn(move || worker(state, agent, rx)));
    }
    drop(rx);

    {
        let mut n = 0usize;
        for s in filtered.iter() {
            if state.should_stop() {
                break;
            }
            let item = WorkItem {
                ip: s.ip,
                cats: s.cats,
                refs: s.refs.clone(),
                parent_text: None,
            };
            state.pending.fetch_add(1, Ordering::SeqCst);
            let mut pending_item = Some(item);
            loop {
                let it = match pending_item.take() {
                    Some(it) => it,
                    None => break,
                };
                match tx.send_timeout(it, Duration::from_secs(1)) {
                    Ok(()) => break,
                    Err(crossbeam_channel::SendTimeoutError::Timeout(it)) => {
                        if state.should_stop() {
                            state.pending.fetch_sub(1, Ordering::SeqCst);
                            break;
                        }
                        pending_item = Some(it);
                        pbar.set_message(format!(
                            "pending {} scanned {} discovered {}",
                            state.pending.load(Ordering::Relaxed),
                            state.scanned.load(Ordering::Relaxed),
                            state.discovered.load(Ordering::Relaxed)
                        ));
                    }
                    Err(crossbeam_channel::SendTimeoutError::Disconnected(_)) => {
                        state.pending.fetch_sub(1, Ordering::SeqCst);
                        break;
                    }
                }
            }
            n += 1;
            if n % 64 == 0 {
                pbar.set_position(n as u64);
                pbar.set_message(format!(
                    "pending {} scanned {} discovered {}",
                    state.pending.load(Ordering::Relaxed),
                    state.scanned.load(Ordering::Relaxed),
                    state.discovered.load(Ordering::Relaxed)
                ));
            }
        }
        pbar.set_position(n as u64);
    }

    drop(tx);
    for h in handles {
        let _ = h.join();
    }
    pbar.finish_with_message("finished");

    let written = state.reporter.lock().unwrap().flush();
    let scanned = state.scanned.load(Ordering::Relaxed);
    let discovered = state.discovered.load(Ordering::Relaxed);
    format!(
        "seeds queued: {total}, scanned: {scanned}, discovered: {discovered}, report rows written: {written}"
    )
}
