//! The ML training datasets: indexing, statistics and human-verdict relabelling.
//! The server never copies files into them; only files put there by hand are trained on.
//!
//! `dataset_paths.json` next to the server (see `yarGen/TRAINING_GUIDE.md`) names the
//! same folders the ML and HydraDragonSig training uses:
//!
//! ```json
//! {
//!   "windows_malware":    "C:\\...\\usbdosyalar\\datamaliciousorder",
//!   "windows_clean":      "C:\\...\\usbdosyalar\\data2",
//!   "android_malware":    "C:\\...\\HydraDragonAV-Mobile\\dataset\\malicious",
//!   "android_clean":      "C:\\...\\HydraDragonAV-Mobile\\dataset\\benign",
//!   "javascript_malware": "C:\\...\\usbdosyalar\\javascript\\malicious",
//!   "javascript_clean":   "C:\\...\\usbdosyalar\\javascript\\data2"
//! }
//! ```
//!
//! Every key also takes a source tag, a display name and/or several folders. `"own"` is
//! your own collection, `"public"` a public dataset you downloaded; a plain path is
//! `"own"`. `"name"` (e.g. "F-Droid") shows the folder as its own line in the public
//! statistics, next to the totals (the name is published, the path never is). A
//! configured folder inside another one (`benign\F-Droid` inside `benign`) keeps its
//! own source and name: the outer folder's walk skips it. Folders whose name starts
//! with `.` (`.cache`, `.git`, ...) are never read:
//!
//! ```json
//! {
//!   "windows_malware": [
//!     "C:\\...\\usbdosyalar\\datamaliciousorder",
//!     { "path": "D:\\public\\some_public_set\\malware", "source": "public", "name": "Public set" }
//!   ],
//!   "android_clean": [
//!     { "path": "C:\\...\\dataset\\benign", "source": "own", "name": "Own APKs" },
//!     { "path": "C:\\...\\dataset\\benign\\F-Droid", "source": "public", "name": "F-Droid" }
//!   ],
//!   "windows_clean": { "path": "C:\\...\\usbdosyalar\\data2", "source": "own" }
//! }
//! ```
//!
//! Duplicates are decided by CONTENT, not by name. At start a background thread hashes
//! every file already in the six folders (whatever its name; `dataset_index.jsonl` caches
//! the digests by path + size + modification time, so later starts only hash new or
//! changed files). Then:
//!
//! * copies of the same content under the same label are duplicates (moved to the
//!   `deleted_from_*` backup folders);
//! * the same content under both labels is a conflict: it goes to
//!   `dataset_conflicts.jsonl` and the dashboard, and you decide.
//!
//! `<SHA256>.<ext>` files are copies earlier builds of this server wrote ("ours").
//!
//! `Dataset::public_stats` counts the unique hashes per platform and label that are only
//! in "own" folders, only in "public" folders, or in both, plus the last 30 days of
//! additions. It holds counts only - never a folder, file name or hash.

use std::collections::{BTreeMap, HashMap};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};

/// Days of additions in `public_stats`.
pub const STATS_DAYS: usize = 30;

/// Backup folders of files taken out of the datasets (`deleted_from_data2_pe`, ...):
/// never indexed or used for training.
pub const BACKUP_PREFIX: &str = "deleted_from_";

/// SHA-256 of an empty file. Empty files carry no sample (a failed copy or download):
/// never indexed, counted or reported as a label conflict.
pub const EMPTY_SHA256: &str = "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855";

#[derive(Debug, Clone, Default, Deserialize)]
pub struct DatasetPaths {
    #[serde(default)]
    pub windows_malware: FolderList,
    #[serde(default)]
    pub windows_clean: FolderList,
    #[serde(default)]
    pub android_malware: FolderList,
    #[serde(default)]
    pub android_clean: FolderList,
    #[serde(default)]
    pub javascript_malware: FolderList,
    #[serde(default)]
    pub javascript_clean: FolderList,
}

/// Where the files of a folder come from.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    /// Your own collection (the default, and where the server writes its copies).
    #[default]
    Own,
    /// A public dataset.
    Public,
}

/// One folder in `dataset_paths.json`: a plain path ("own") or
/// `{ "path", "source", "name" }`. `name` is a display name for the statistics
/// (e.g. "F-Droid"); it is shown on the website, the path never is.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
enum FolderSpec {
    Path(PathBuf),
    Tagged {
        path: PathBuf,
        #[serde(default)]
        source: Source,
        #[serde(default)]
        name: Option<String>,
    },
}

impl FolderSpec {
    fn into_parts(self) -> ((PathBuf, Source), Option<String>) {
        match self {
            FolderSpec::Path(p) => ((p, Source::Own), None),
            FolderSpec::Tagged { path, source, name } => {
                let name = name
                    .map(|n| n.trim().chars().take(48).collect::<String>())
                    .filter(|n| !n.is_empty());
                ((path, source), name)
            }
        }
    }
}

/// The folders of one platform + label: `null`, one folder or an array of folders,
/// with the display name of each (same order).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FolderList(pub Vec<(PathBuf, Source)>, pub Vec<Option<String>>);

fn folder_list(specs: Vec<FolderSpec>) -> FolderList {
    let (folders, names) = specs.into_iter().map(FolderSpec::into_parts).unzip();
    FolderList(folders, names)
}

impl FolderList {
    #[cfg(test)]
    pub fn own(path: impl Into<PathBuf>) -> Self {
        FolderList(vec![(path.into(), Source::Own)], vec![None])
    }
}

impl<'de> Deserialize<'de> for FolderList {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum OneOrMany {
            One(FolderSpec),
            Many(Vec<FolderSpec>),
        }
        Ok(match Option::<OneOrMany>::deserialize(d)? {
            None => FolderList::default(),
            Some(OneOrMany::One(f)) => folder_list(vec![f]),
            Some(OneOrMany::Many(v)) => folder_list(v),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Platform {
    Windows,
    Android,
    JavaScript,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Label {
    Malware,
    Clean,
}

impl Platform {
    pub const ALL: [Platform; 3] = [Platform::Windows, Platform::Android, Platform::JavaScript];

    /// Key in the public stats.
    pub fn key(self) -> &'static str {
        match self {
            Platform::Windows => "windows",
            Platform::Android => "android",
            Platform::JavaScript => "javascript",
        }
    }
}

impl Label {
    pub const ALL: [Label; 2] = [Label::Malware, Label::Clean];

    /// Key in the public stats.
    pub fn key(self) -> &'static str {
        match self {
            Label::Malware => "malware",
            Label::Clean => "clean",
        }
    }

    fn other(self) -> Self {
        match self {
            Label::Malware => Label::Clean,
            Label::Clean => Label::Malware,
        }
    }
}

pub fn config_path() -> PathBuf {
    crate::config::app_dir().join("dataset_paths.json")
}

impl DatasetPaths {
    fn any(&self) -> bool {
        !self.folders().is_empty()
    }

    fn list(&self, platform: Platform, label: Label) -> &FolderList {
        match (platform, label) {
            (Platform::Windows, Label::Malware) => &self.windows_malware,
            (Platform::Windows, Label::Clean) => &self.windows_clean,
            (Platform::Android, Label::Malware) => &self.android_malware,
            (Platform::Android, Label::Clean) => &self.android_clean,
            (Platform::JavaScript, Label::Malware) => &self.javascript_malware,
            (Platform::JavaScript, Label::Clean) => &self.javascript_clean,
        }
    }

    /// Display name of a configured folder (`name` in dataset_paths.json).
    pub fn name_of(&self, platform: Platform, label: Label, dir: &Path) -> Option<String> {
        let l = self.list(platform, label);
        l.0.iter()
            .position(|(p, _)| p == dir)
            .and_then(|i| l.1.get(i).cloned().flatten())
    }

    /// Configured folders of the same platform and label that lie inside `dir`: their
    /// files belong to them (their own source and name), not to `dir`.
    pub fn nested_in(&self, platform: Platform, label: Label, dir: &Path) -> Vec<PathBuf> {
        self.list(platform, label)
            .0
            .iter()
            .filter(|(p, _)| is_inside(p, dir))
            .map(|(p, _)| p.clone())
            .collect()
    }

    /// Configured folders of ANY platform/label that lie inside `dir`. A clean
    /// parent folder must not absorb a nested malware folder (and vice versa):
    /// walking the parent would otherwise tag those files with both labels, the
    /// same physical path appearing under Malware and Clean (the "label
    /// conflict" whose paths were repeated).
    pub fn nested_any_in(&self, dir: &Path) -> Vec<PathBuf> {
        let mut out: Vec<PathBuf> = Vec::new();
        for (_, _, _, p) in self.folders() {
            if is_inside(&p, dir) && !out.iter().any(|q| path_key(q) == path_key(&p)) {
                out.push(p);
            }
        }
        out
    }

    /// Every configured folder with its platform, label and source.
    ///
    /// A path listed twice (same key, or the same physical folder configured under
    /// another platform/label, e.g. `data2` in both `windows_clean` and
    /// `android_clean`) is walked once: indexing the same files again duplicated
    /// every `Entry`, inflated `indexed_files` and printed conflict reports with
    /// the same path four times.
    pub fn folders(&self) -> Vec<(Platform, Label, Source, PathBuf)> {
        let mut out: Vec<(Platform, Label, Source, PathBuf)> = Vec::new();
        let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
        for platform in Platform::ALL {
            for label in Label::ALL {
                for (p, source) in &self.list(platform, label).0 {
                    if p.as_os_str().is_empty() {
                        continue;
                    }
                    let key = path_key(p);
                    if !seen.insert(key) {
                        continue;
                    }
                    out.push((platform, label, *source, p.clone()));
                }
            }
        }
        out
    }
}

/// One file of the datasets.
#[derive(Debug, Clone)]
struct Entry {
    platform: Platform,
    label: Label,
    path: PathBuf,
    /// `<SHA256>.<ext>` written by this server (only those are ever removed).
    ours: bool,
    /// Own collection or public dataset (from the folder).
    source: Source,
    /// When the file arrived (creation time, else modification time; Unix seconds).
    added: u64,
    /// Display name of its folder (statistics), if the folder has one.
    group: Option<Arc<str>>,
    /// Remembered from `dataset_index.jsonl` while its folder is not reachable (another
    /// PC, the cloud server): counted, never moved, removed or used as a move target.
    offline: bool,
}

/// Line of `dataset_index.jsonl` (digest cache).
#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct CacheLine {
    pub(crate) p: String,
    pub(crate) s: u64,
    pub(crate) m: u64,
    pub(crate) h: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DatasetStatus {
    pub ready: bool,
    pub indexed_files: u64,
    pub conflicts: u64,
    /// Files moved to the folder of their human verdict, or removed as duplicates of a
    /// file already there (`dataset_moves.jsonl`).
    pub moved_by_human: u64,
    /// Copies of the same content in the dataset folders removed at indexing.
    pub duplicates_removed: u64,
}

/// Unique hashes by where they are: only own folders, only public folders, both, or
/// only sent by users (scanned by the server, in no dataset folder).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct SourceCounts {
    pub own_only: u64,
    pub public_only: u64,
    pub both: u64,
    pub users_only: u64,
}

impl SourceCounts {
    fn bump(&mut self, own: bool, public: bool) {
        match (own, public) {
            (true, true) => self.both += 1,
            (true, false) => self.own_only += 1,
            (false, true) => self.public_only += 1,
            (false, false) => {}
        }
    }

    pub fn total(&self) -> u64 {
        self.own_only + self.public_only + self.both + self.users_only
    }
}

/// One file users sent (threat intel): platform from its file name, label from its
/// verdict (None = unknown, suspicious or possible clean: counted under "all" only).
#[derive(Debug, Clone)]
pub struct UserFile {
    /// SHA-256, any case.
    pub sha256: String,
    pub platform: Option<Platform>,
    pub label: Option<Label>,
    /// First seen (Unix seconds).
    pub added: u64,
}

/// Group name of the files users sent in `PublicStats::groups` (the site translates it).
pub const USERS_GROUP: &str = "@users";

/// One file of an archive folder (`archived.rs`): counted like a file of an own dataset
/// folder named `group`, also after it was deleted from disk.
#[derive(Debug, Clone)]
pub struct ArchivedSample {
    /// SHA-256, any case.
    pub sha256: String,
    pub platform: Platform,
    pub label: Label,
    /// When it arrived in the archive folder (Unix seconds).
    pub added: u64,
    pub group: String,
}

impl UserFile {
    /// From a threat-intel record: effective verdict (human first) and file names.
    pub fn new<N: AsRef<str>>(sha256: &str, verdict: &str, names: &[N], first_seen: &str) -> Self {
        UserFile {
            sha256: sha256.to_string(),
            platform: names.iter().find_map(|n| platform_of_name(n.as_ref())),
            label: human_label(verdict),
            added: chrono::DateTime::parse_from_rfc3339(first_seen)
                .map_or(0, |d| d.timestamp().max(0) as u64),
        }
    }
}

/// Platform of a file known only by name (no content): PE, APK or JavaScript extensions.
pub fn platform_of_name(name: &str) -> Option<Platform> {
    let lower = name.to_ascii_lowercase();
    let ext = lower.rsplit_once('.').map(|(_, e)| e)?;
    match ext {
        "exe" | "dll" | "sys" | "scr" | "ocx" | "cpl" | "drv" | "efi" | "mui" | "com" | "ax"
        | "acm" | "pyd" | "node" => Some(Platform::Windows),
        "apk" | "xapk" | "apks" => Some(Platform::Android),
        "js" | "mjs" | "cjs" | "jse" => Some(Platform::JavaScript),
        _ => None,
    }
}

/// Hashes first seen on one UTC day (`YYYY-MM-DD`), by where they are now.
#[derive(Debug, Clone, Serialize)]
pub struct DayCounts {
    pub date: String,
    #[serde(flatten)]
    pub counts: SourceCounts,
}

/// One platform + label filter (either may be "all").
#[derive(Debug, Clone, Serialize)]
pub struct StatsCell {
    #[serde(flatten)]
    pub counts: SourceCounts,
    pub total: u64,
    /// The last `STATS_DAYS` days, oldest first, zero days included.
    pub daily: Vec<DayCounts>,
}

/// Counts only - no folder, file name or hash. `cells[platform][label]` with
/// platform in all/windows/android/javascript and label in all/malware/clean.
#[derive(Debug, Clone, Serialize)]
pub struct PublicStats {
    pub days: usize,
    pub cells: BTreeMap<&'static str, BTreeMap<&'static str, StatsCell>>,
    /// Per folder display name (`name` in dataset_paths.json; unnamed folders are not
    /// listed): `groups[name][platform][label]`, unique hashes, same filters and days
    /// as `cells`. A hash in two named folders counts in both.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub groups: BTreeMap<String, BTreeMap<&'static str, BTreeMap<&'static str, GroupCell>>>,
}

/// Unique hashes of one named folder group for one platform + label filter.
#[derive(Debug, Clone, Serialize)]
pub struct GroupCell {
    pub total: u64,
    /// The last `STATS_DAYS` days, oldest first (same dates as `cells`).
    pub daily: Vec<u64>,
}

pub struct Dataset {
    paths: DatasetPaths,
    /// SHA-256 (upper case) -> every dataset file with that content.
    index: Mutex<HashMap<String, Vec<Entry>>>,
    ready: AtomicBool,
    indexed_files: AtomicU64,
    conflicts: AtomicU64,
    /// Human verdicts that arrived before the index was ready (applied when it is).
    pending_human: Mutex<Vec<(String, Label)>>,
    /// Files moved to the folder of their human verdict, or removed there as duplicates.
    moved_by_human: AtomicU64,
    /// Copies of the same content (same platform and label) removed by the indexer.
    duplicates_removed: AtomicU64,
    /// Off only in tests that count duplicates on purpose.
    remove_dups: AtomicBool,
    /// Digest cache rows collected during read-only standby indexing, flushed after takeover.
    standby_fresh: Mutex<Option<Vec<CacheLine>>>,
    /// Where conflicts and the digest cache go (app_dir normally; a temp dir in tests).
    state_dir: PathBuf,
}

impl Dataset {
    /// `dataset_paths.json` next to the server; None when absent, empty or on the
    /// read-only archive server. Starts the background indexer.
    pub fn load() -> Option<Arc<Self>> {
        let ds = Arc::new(Self::from_config()?);
        let bg = Arc::clone(&ds);
        let _ = std::thread::Builder::new()
            .name("dataset-index".into())
            .spawn(move || bg.build_index());
        Some(ds)
    }

    /// Standby (seamless update): walks and hashes dataset folders read-only in a
    /// background thread and waits to write `dataset_index.jsonl`, dedupe, or move
    /// files until `finalize_takeover` runs after the old server exits.
    pub fn load_standby() -> Option<(Arc<Self>, std::thread::JoinHandle<()>)> {
        let ds = Arc::new(Self::from_config()?);
        let bg = Arc::clone(&ds);
        match std::thread::Builder::new()
            .name("dataset-standby".into())
            .spawn(move || bg.build_index_standby())
        {
            Ok(handle) => Some((ds, handle)),
            Err(_) => None,
        }
    }

    /// Indexes the folders of `dataset_paths.json` now and writes `dataset_index.jsonl`
    /// (`--index-archived`). False when there is no usable dataset_paths.json.
    pub fn index_now() -> bool {
        match Self::from_config() {
            Some(ds) => {
                ds.build_index();
                true
            }
            None => false,
        }
    }

    pub fn from_config() -> Option<Self> {
        if crate::config::is_archive() {
            return None;
        }
        let path = config_path();
        let text = std::fs::read_to_string(&path).ok()?;
        let paths = match serde_json::from_str::<DatasetPaths>(&text) {
            Ok(p) if p.any() => p,
            Ok(_) => return None,
            Err(e) => {
                eprintln!("[dataset] {} ignored: {e}", path.display());
                return None;
            }
        };
        eprintln!("[dataset] ML dataset folders from {}", path.display());
        Some(Self::new(paths, crate::config::app_dir()))
    }

    fn new(paths: DatasetPaths, state_dir: PathBuf) -> Self {
        Dataset {
            paths,
            index: Mutex::new(HashMap::new()),
            ready: AtomicBool::new(false),
            indexed_files: AtomicU64::new(0),
            conflicts: AtomicU64::new(0),
            pending_human: Mutex::new(Vec::new()),
            moved_by_human: AtomicU64::new(0),
            duplicates_removed: AtomicU64::new(0),
            remove_dups: AtomicBool::new(true),
            standby_fresh: Mutex::new(None),
            state_dir,
        }
    }

    pub fn status(&self) -> DatasetStatus {
        DatasetStatus {
            ready: self.ready.load(Ordering::Relaxed),
            indexed_files: self.indexed_files.load(Ordering::Relaxed),
            conflicts: self.conflicts.load(Ordering::Relaxed),
            moved_by_human: self.moved_by_human.load(Ordering::Relaxed),
            duplicates_removed: self.duplicates_removed.load(Ordering::Relaxed),
        }
    }

    /// Copies this server wrote into the dataset folders (`<SHA256>.<ext>`) whose
    /// content is in `kept` (upper-case SHA-256 of the multron_incoming files, which
    /// carry the telemetry): counted (`dry_run`) or moved to the backup folder
    /// (`backup_dir`; nothing is deleted). Files that were in the
    /// dataset folders before (your own and public collections) are never touched.
    /// Each removal is a "duplicate_removed" line in `dataset_moves.jsonl`.
    /// None until the index is ready. Returns (files, bytes).
    pub fn remove_copies_of_kept(
        &self,
        kept: &std::collections::HashSet<String>,
        dry_run: bool,
    ) -> Option<(u64, u64)> {
        if !self.ready.load(Ordering::Relaxed) {
            return None;
        }
        let (mut files, mut bytes) = (0u64, 0u64);
        let mut log = if dry_run {
            None
        } else {
            std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(self.moves_file())
                .ok()
        };
        let mut index = self.index.lock().unwrap();
        for (sha, entries) in index.iter_mut() {
            if !kept.contains(sha) {
                continue;
            }
            entries.retain(|e| {
                if !e.ours || e.offline {
                    return true;
                }
                let len = std::fs::metadata(&e.path).map(|m| m.len()).unwrap_or(0);
                if dry_run {
                    files += 1;
                    bytes += len;
                    return true;
                }
                let backup = match self.to_backup(e.platform, e.label, &e.path, sha) {
                    Ok(b) => b,
                    Err(err) => {
                        eprintln!(
                            "[dataset] could not move {} to the backup folder: {err}",
                            e.path.display()
                        );
                        return true;
                    }
                };
                files += 1;
                bytes += len;
                if let Some(f) = log.as_mut() {
                    let line = serde_json::json!({
                        "time": chrono::Utc::now().to_rfc3339(),
                        "action": "duplicate_removed",
                        "sha256": sha,
                        "platform": e.platform,
                        "from_label": e.label,
                        "to_label": e.label,
                        "from": e.path.display().to_string(),
                        "backup": backup.display().to_string(),
                        "duplicate_of": "multron_incoming",
                        "reason": "copy of a multron_incoming file",
                    });
                    let _ = writeln!(f, "{line}");
                }
                false
            });
        }
        index.retain(|_, v| !v.is_empty());
        drop(index);
        if !dry_run && files > 0 {
            self.indexed_files.fetch_sub(files, Ordering::Relaxed);
            self.duplicates_removed.fetch_add(files, Ordering::Relaxed);
        }
        Some((files, bytes))
    }

    /// Public counts per platform and label (None until the index is ready). `users`:
    /// every file users sent, counted as "users_only" where no dataset folder has it.
    #[cfg(test)]
    pub fn public_stats(&self, users: &[UserFile]) -> Option<PublicStats> {
        if !self.ready.load(Ordering::Relaxed) {
            return None;
        }
        Some(self.public_stats_at(now_secs(), users))
    }

    /// `public_stats` with the files of the archive folders counted as own files.
    pub fn public_stats_with(
        &self,
        users: &[UserFile],
        archived: &[ArchivedSample],
    ) -> Option<PublicStats> {
        if !self.ready.load(Ordering::Relaxed) {
            return None;
        }
        Some(self.public_stats_full(now_secs(), users, archived))
    }

    #[cfg(test)]
    fn public_stats_at(&self, now: u64, users: &[UserFile]) -> PublicStats {
        self.public_stats_full(now, users, &[])
    }

    /// Every hash is counted once per filter: "own_only" when all its files in the
    /// filter are in own folders, "public_only" when all are in public folders, "both"
    /// otherwise. A hash's day is the earliest arrival of its files in the filter.
    /// A hash users sent that is in no dataset folder of the filter is "users_only"
    /// (day: first seen); all of them also form the `USERS_GROUP` group. Archive-folder
    /// files count as files of an own folder named after their group.
    fn public_stats_full(
        &self,
        now: u64,
        users: &[UserFile],
        archived: &[ArchivedSample],
    ) -> PublicStats {
        const PLATFORMS: [Option<Platform>; 4] = [
            None,
            Some(Platform::Windows),
            Some(Platform::Android),
            Some(Platform::JavaScript),
        ];
        const LABELS: [Option<Label>; 3] = [None, Some(Label::Malware), Some(Label::Clean)];
        let today = now / 86_400;
        let first = today + 1 - STATS_DAYS as u64;
        let mut acc = vec![
            (
                SourceCounts::default(),
                vec![SourceCounts::default(); STATS_DAYS]
            );
            12
        ];
        let mut gacc: BTreeMap<Arc<str>, Vec<(u64, Vec<u64>)>> = BTreeMap::new();
        {
            let index = self.index.lock().unwrap();
            // Archive-folder files as entries of own folders (no path: never moved).
            let mut extra: HashMap<String, Vec<Entry>> = HashMap::new();
            let mut names: HashMap<&str, Arc<str>> = HashMap::new();
            for a in archived {
                let sha = a.sha256.to_ascii_uppercase();
                if sha == EMPTY_SHA256 {
                    continue;
                }
                let group = Arc::clone(
                    names
                        .entry(a.group.as_str())
                        .or_insert_with(|| Arc::from(a.group.as_str())),
                );
                extra.entry(sha).or_default().push(Entry {
                    platform: a.platform,
                    label: a.label,
                    path: PathBuf::new(),
                    ours: false,
                    source: Source::Own,
                    added: a.added,
                    group: Some(group),
                    offline: true,
                });
            }
            let mut count_hash = |entries: &[Entry]| {
                // Named groups: earliest arrival per platform x label, per group.
                let mut gcells: Vec<(Arc<str>, [u64; 6])> = Vec::new();
                for e in entries {
                    let Some(g) = e.group.as_ref() else { continue };
                    let i = match gcells.iter().position(|(n, _)| n == g) {
                        Some(i) => i,
                        None => {
                            gcells.push((Arc::clone(g), [u64::MAX; 6]));
                            gcells.len() - 1
                        }
                    };
                    let c = &mut gcells[i].1[platform_idx(e.platform) * 2 + label_idx(e.label)];
                    *c = (*c).min(e.added);
                }
                for (name, cell) in &gcells {
                    let a = gacc
                        .entry(Arc::clone(name))
                        .or_insert_with(|| vec![(0, vec![0; STATS_DAYS]); 12]);
                    for (pi, pf) in PLATFORMS.iter().enumerate() {
                        for (li, lf) in LABELS.iter().enumerate() {
                            let mut added = u64::MAX;
                            for p in Platform::ALL {
                                for l in Label::ALL {
                                    if pf.is_none_or(|x| x == p) && lf.is_none_or(|x| x == l) {
                                        added = added.min(cell[platform_idx(p) * 2 + label_idx(l)]);
                                    }
                                }
                            }
                            if added == u64::MAX {
                                continue;
                            }
                            let slot = &mut a[pi * 3 + li];
                            slot.0 += 1;
                            let day = added / 86_400;
                            if (first..=today).contains(&day) {
                                slot.1[(day - first) as usize] += 1;
                            }
                        }
                    }
                }
                // (in own, in public, earliest arrival) per platform x label.
                let mut cell = [(false, false, u64::MAX); 6];
                for e in entries {
                    let c = &mut cell[platform_idx(e.platform) * 2 + label_idx(e.label)];
                    match e.source {
                        Source::Own => c.0 = true,
                        Source::Public => c.1 = true,
                    }
                    c.2 = c.2.min(e.added);
                }
                for (pi, pf) in PLATFORMS.iter().enumerate() {
                    for (li, lf) in LABELS.iter().enumerate() {
                        let (mut own, mut public, mut added) = (false, false, u64::MAX);
                        for p in Platform::ALL {
                            if pf.is_some_and(|x| x != p) {
                                continue;
                            }
                            for l in Label::ALL {
                                if lf.is_some_and(|x| x != l) {
                                    continue;
                                }
                                let c = cell[platform_idx(p) * 2 + label_idx(l)];
                                own |= c.0;
                                public |= c.1;
                                added = added.min(c.2);
                            }
                        }
                        if !own && !public {
                            continue;
                        }
                        let a = &mut acc[pi * 3 + li];
                        a.0.bump(own, public);
                        let day = added / 86_400;
                        if (first..=today).contains(&day) {
                            a.1[(day - first) as usize].bump(own, public);
                        }
                    }
                }
            };
            for (sha, entries) in index.iter() {
                match extra.get(sha) {
                    Some(x) => count_hash(&[entries.as_slice(), x.as_slice()].concat()),
                    None => count_hash(entries),
                }
            }
            for (sha, x) in &extra {
                if !index.contains_key(sha) {
                    count_hash(x);
                }
            }
            // Files users sent. Several records of one hash count once.
            let mut seen: std::collections::HashSet<String> =
                std::collections::HashSet::with_capacity(users.len());
            let mut uacc = vec![(0u64, vec![0u64; STATS_DAYS]); 12];
            for u in users {
                let sha = u.sha256.to_ascii_uppercase();
                if sha == EMPTY_SHA256 || !seen.insert(sha.clone()) {
                    continue;
                }
                let entries: Vec<&Entry> = index
                    .get(&sha)
                    .into_iter()
                    .chain(extra.get(&sha))
                    .flatten()
                    .collect();
                let day = u.added / 86_400;
                let day = (first..=today)
                    .contains(&day)
                    .then(|| (day - first) as usize);
                for (pi, pf) in PLATFORMS.iter().enumerate() {
                    if pf.is_some_and(|x| Some(x) != u.platform) {
                        continue;
                    }
                    for (li, lf) in LABELS.iter().enumerate() {
                        if lf.is_some_and(|x| Some(x) != u.label) {
                            continue;
                        }
                        let g = &mut uacc[pi * 3 + li];
                        g.0 += 1;
                        if let Some(d) = day {
                            g.1[d] += 1;
                        }
                        let in_dataset = entries.iter().any(|e| {
                            pf.is_none_or(|x| x == e.platform) && lf.is_none_or(|x| x == e.label)
                        });
                        if in_dataset {
                            continue;
                        }
                        let a = &mut acc[pi * 3 + li];
                        a.0.users_only += 1;
                        if let Some(d) = day {
                            a.1[d].users_only += 1;
                        }
                    }
                }
            }
            if !seen.is_empty() {
                gacc.insert(Arc::from(USERS_GROUP), uacc);
            }
        }
        let dates: Vec<String> = (0..STATS_DAYS as u64)
            .map(|i| {
                chrono::DateTime::from_timestamp(((first + i) * 86_400) as i64, 0)
                    .map(|d| d.format("%Y-%m-%d").to_string())
                    .unwrap_or_default()
            })
            .collect();
        let mut cells: BTreeMap<&'static str, BTreeMap<&'static str, StatsCell>> = BTreeMap::new();
        for (pi, pf) in PLATFORMS.iter().enumerate() {
            for (li, lf) in LABELS.iter().enumerate() {
                let (counts, days) = &acc[pi * 3 + li];
                let daily = dates
                    .iter()
                    .zip(days)
                    .map(|(date, c)| DayCounts {
                        date: date.clone(),
                        counts: *c,
                    })
                    .collect();
                cells
                    .entry(pf.map_or("all", Platform::key))
                    .or_default()
                    .insert(
                        lf.map_or("all", Label::key),
                        StatsCell {
                            counts: *counts,
                            total: counts.total(),
                            daily,
                        },
                    );
            }
        }
        let mut groups: BTreeMap<
            String,
            BTreeMap<&'static str, BTreeMap<&'static str, GroupCell>>,
        > = BTreeMap::new();
        for (name, a) in gacc {
            let g = groups.entry(name.to_string()).or_default();
            for (pi, pf) in PLATFORMS.iter().enumerate() {
                for (li, lf) in LABELS.iter().enumerate() {
                    let (total, daily) = &a[pi * 3 + li];
                    if *total == 0 {
                        continue;
                    }
                    g.entry(pf.map_or("all", Platform::key))
                        .or_default()
                        .insert(
                            lf.map_or("all", Label::key),
                            GroupCell {
                                total: *total,
                                daily: daily.clone(),
                            },
                        );
                }
            }
        }
        PublicStats {
            days: STATS_DAYS,
            cells,
            groups,
        }
    }

    /// `dataset_conflicts.jsonl`: one JSON object per conflict, newest last.
    pub fn conflicts_file(&self) -> PathBuf {
        self.state_dir.join("dataset_conflicts.jsonl")
    }

    /// `dataset_index.jsonl`: legacy digest cache (migrated once to `dataset_index.db`).
    fn cache_file(&self) -> PathBuf {
        self.state_dir.join("dataset_index.jsonl")
    }

    /// `dataset_index.db`: SQLite digest cache (path, size, mtime, SHA-256).
    fn cache_db_file(&self) -> PathBuf {
        self.state_dir.join("dataset_index.db")
    }

    fn cache_snap_file(&self) -> PathBuf {
        self.state_dir.join("dataset_index.snap")
    }

    fn read_db_write_seq(conn: &rusqlite::Connection) -> u64 {
        use rusqlite::OptionalExtension;
        conn.query_row("SELECT value FROM meta WHERE key = 'write_seq'", [], |r| {
            r.get::<_, String>(0)
        })
        .optional()
        .ok()
        .flatten()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0)
    }

    fn bump_db_write_seq(conn: &rusqlite::Connection) -> u64 {
        let next = Self::read_db_write_seq(conn).saturating_add(1);
        let _ = conn.execute(
            "INSERT INTO meta (key, value) VALUES ('write_seq', ?1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            rusqlite::params![next.to_string()],
        );
        next
    }

    pub(crate) fn write_cache_snap(
        path: &Path,
        write_seq: u64,
        lines: &[CacheLine],
    ) -> std::io::Result<()> {
        use std::io::Write;
        const MAGIC: &[u8; 8] = b"DSIX\x01\0\0\0";
        let tmp = path.with_extension("snap.tmp");
        let f = std::fs::File::create(&tmp)?;
        let mut w = std::io::BufWriter::with_capacity(4 * 1024 * 1024, f);
        w.write_all(MAGIC)?;
        w.write_all(&write_seq.to_le_bytes())?;
        w.write_all(&(lines.len() as u64).to_le_bytes())?;
        for c in lines {
            let pb = c.p.as_bytes();
            let hb = c.h.as_bytes();
            w.write_all(&(pb.len() as u32).to_le_bytes())?;
            w.write_all(pb)?;
            w.write_all(&c.s.to_le_bytes())?;
            w.write_all(&c.m.to_le_bytes())?;
            w.write_all(&(hb.len() as u16).to_le_bytes())?;
            w.write_all(hb)?;
        }
        w.flush()?;
        drop(w);
        if std::fs::rename(&tmp, path).is_err() {
            let _ = std::fs::remove_file(path);
            std::fs::rename(&tmp, path)?;
        }
        Ok(())
    }

    pub(crate) fn read_cache_snap(
        path: &Path,
        expected_seq: u64,
    ) -> Option<HashMap<String, (u64, u64, String)>> {
        use std::io::Read;
        const MAGIC: &[u8; 8] = b"DSIX\x01\0\0\0";
        let f = std::fs::File::open(path).ok()?;
        let mut r = BufReader::with_capacity(4 * 1024 * 1024, f);
        let mut magic = [0u8; 8];
        r.read_exact(&mut magic).ok()?;
        if &magic != MAGIC {
            return None;
        }
        let mut b8 = [0u8; 8];
        r.read_exact(&mut b8).ok()?;
        let snap_seq = u64::from_le_bytes(b8);
        if snap_seq != expected_seq {
            return None;
        }
        r.read_exact(&mut b8).ok()?;
        let count = u64::from_le_bytes(b8) as usize;
        let mut map = HashMap::with_capacity(count);
        let mut b4 = [0u8; 4];
        let mut b2 = [0u8; 2];
        let mut buf = Vec::with_capacity(512);
        for _ in 0..count {
            r.read_exact(&mut b4).ok()?;
            let plen = u32::from_le_bytes(b4) as usize;
            if plen > 16 * 1024 {
                return None;
            }
            buf.resize(plen, 0);
            r.read_exact(&mut buf).ok()?;
            let p = String::from_utf8(buf.clone()).ok()?;
            r.read_exact(&mut b8).ok()?;
            let s = u64::from_le_bytes(b8);
            r.read_exact(&mut b8).ok()?;
            let m = u64::from_le_bytes(b8);
            r.read_exact(&mut b2).ok()?;
            let hlen = u16::from_le_bytes(b2) as usize;
            buf.resize(hlen, 0);
            r.read_exact(&mut buf).ok()?;
            let h = String::from_utf8(buf.clone()).ok()?;
            map.insert(p, (s, m, h));
        }
        Some(map)
    }

    fn open_cache_db(&self) -> rusqlite::Result<rusqlite::Connection> {
        let conn = rusqlite::Connection::open(self.cache_db_file())?;
        conn.busy_timeout(std::time::Duration::from_secs(30))?;
        conn.pragma_update(None, "cache_size", -65536i64)?;
        conn.pragma_update(None, "temp_store", "MEMORY")?;
        let _ = conn.pragma_update(None, "mmap_size", 256i64 * 1024 * 1024);
        let mode: String = conn
            .query_row("PRAGMA journal_mode", [], |r| r.get(0))
            .unwrap_or_default();
        if !mode.eq_ignore_ascii_case("wal") {
            conn.pragma_update(None, "journal_mode", "WAL")?;
        }
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        conn.pragma_update(
            None,
            "journal_size_limit",
            crate::insight_db::WAL_SIZE_LIMIT,
        )?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS files (
                 p TEXT PRIMARY KEY,
                 s INTEGER NOT NULL,
                 m INTEGER NOT NULL,
                 h TEXT NOT NULL
             ) WITHOUT ROWID;
             CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);",
        )?;
        Ok(conn)
    }

    fn migrate_cache_jsonl(&self, conn: &rusqlite::Connection) {
        use rusqlite::OptionalExtension;
        let already: Option<String> = conn
            .query_row(
                "SELECT value FROM meta WHERE key = 'migrated_jsonl'",
                [],
                |r| r.get(0),
            )
            .optional()
            .ok()
            .flatten();
        let jsonl = self.cache_file();
        if already.as_deref() == Some("1") || !jsonl.is_file() {
            return;
        }
        let Ok(f) = std::fs::File::open(&jsonl) else {
            return;
        };
        let t = std::time::Instant::now();
        eprintln!(
            "[dataset] migrating {} into SQLite (once)...",
            jsonl.display()
        );
        let mut batch: Vec<CacheLine> = Vec::with_capacity(20_000);
        let mut total = 0usize;
        let flush = |batch: &mut Vec<CacheLine>| -> rusqlite::Result<()> {
            if batch.is_empty() {
                return Ok(());
            }
            let tx = conn.unchecked_transaction()?;
            {
                let mut st = tx.prepare_cached(
                    "INSERT INTO files (p, s, m, h) VALUES (?1, ?2, ?3, ?4)
                     ON CONFLICT(p) DO UPDATE SET s = excluded.s, m = excluded.m, h = excluded.h",
                )?;
                for c in batch.drain(..) {
                    st.execute(rusqlite::params![c.p, c.s as i64, c.m as i64, c.h])?;
                }
            }
            tx.commit()
        };
        for line in BufReader::with_capacity(1 << 20, f)
            .lines()
            .map_while(Result::ok)
        {
            if let Ok(c) = serde_json::from_str::<CacheLine>(&line) {
                batch.push(c);
                total += 1;
                if total % 100_000 == 0 {
                    eprintln!(
                        "[dataset] migrating... {total} lines ({:.1}s)",
                        t.elapsed().as_secs_f64()
                    );
                }
                if batch.len() >= 20_000 {
                    let _ = flush(&mut batch);
                }
            }
        }
        let _ = flush(&mut batch);
        let _ = conn.execute(
            "INSERT INTO meta (key, value) VALUES ('migrated_jsonl', '1')
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            [],
        );
        eprintln!(
            "[dataset] migrated {total} digest(s) from {} into SQLite in {:.1}s",
            jsonl.display(),
            t.elapsed().as_secs_f64()
        );
    }

    /// The last `limit` conflicts (newest first) for the dashboard.
    pub fn recent_conflicts(&self, limit: usize) -> Vec<serde_json::Value> {
        let Ok(text) = std::fs::read_to_string(self.conflicts_file()) else {
            return Vec::new();
        };
        text.lines()
            .rev()
            .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
            .filter(|v| {
                !v["sha256"]
                    .as_str()
                    .is_some_and(|h| h.eq_ignore_ascii_case(EMPTY_SHA256))
            })
            .take(limit)
            .collect()
    }

    /// Drops the "existing" conflicts of earlier index builds (each build finds them
    /// again) and lines about empty files; label conflicts found by human verdicts stay.
    fn prune_conflicts(&self) {
        let path = self.conflicts_file();
        let Ok(text) = std::fs::read_to_string(&path) else {
            return;
        };
        let kept: Vec<&str> = text
            .lines()
            .filter(|l| {
                serde_json::from_str::<serde_json::Value>(l).is_ok_and(|v| {
                    v["kind"] != "existing"
                        && !v["sha256"]
                            .as_str()
                            .is_some_and(|h| h.eq_ignore_ascii_case(EMPTY_SHA256))
                })
            })
            .collect();
        if kept.len() != text.lines().count() {
            let mut out = kept.join("\n");
            if !out.is_empty() {
                out.push('\n');
            }
            let _ = std::fs::write(&path, out);
        }
    }

    /// Read-only walk and SHA-256 pass over the configured folders (reusing cached digests).
    ///
    /// Folders are indexed in parallel (bounded to 4 threads) and their results are
    /// merged in configured folder order, so the resulting map and digest cache are
    /// identical to the old sequential walk. Reachability of each root is probed with
    /// a timeout on its own helper: a dead mapped drive or sleeping USB root that used
    /// to block `is_dir()` for many seconds is treated as offline instead of stalling
    /// the whole index.
    fn scan_index(&self) -> (HashMap<String, Vec<Entry>>, Vec<CacheLine>, u64, u64, bool) {
        let mut cache: HashMap<String, (u64, u64, String)> = HashMap::new();
        let mut fresh: Vec<CacheLine> = Vec::new();
        let mut loaded_from_snap = false;
        let snap_path = self.cache_snap_file();
        match self.open_cache_db() {
            Ok(conn) => {
                if !crate::config::is_archive() && !crate::config::is_standby() {
                    self.migrate_cache_jsonl(&conn);
                }
                let db_seq = Self::read_db_write_seq(&conn);
                if let Some(snap_map) = Self::read_cache_snap(&snap_path, db_seq) {
                    cache = snap_map;
                    fresh.reserve(cache.len());
                    loaded_from_snap = true;
                } else {
                    crate::kv_db::prewarm_sqlite_file(&self.cache_db_file());
                    let est = std::fs::metadata(self.cache_db_file())
                        .map(|m| (m.len() / 180) as usize)
                        .unwrap_or(0)
                        .min(5_000_000);
                    cache.reserve(est);
                    fresh.reserve(est);
                    if let Ok(mut st) = conn.prepare("SELECT p, s, m, h FROM files") {
                        if let Ok(mut rows) = st.query([]) {
                            while let Ok(Some(r)) = rows.next() {
                                let Ok(p) = r.get::<_, String>(0) else {
                                    continue;
                                };
                                let s = r.get::<_, i64>(1).unwrap_or(0).max(0) as u64;
                                let m = r.get::<_, i64>(2).unwrap_or(0).max(0) as u64;
                                let Ok(h) = r.get::<_, String>(3) else {
                                    continue;
                                };
                                cache.insert(p, (s, m, h));
                            }
                        }
                    }
                }
            }
            Err(_) => {
                if let Ok(f) = std::fs::File::open(self.cache_file()) {
                    if let Ok(md) = f.metadata() {
                        let guess = (md.len() / 140).min(50_000_000) as usize;
                        cache.reserve(guess);
                        fresh.reserve(guess);
                    }
                    for line in BufReader::with_capacity(1 << 20, f)
                        .lines()
                        .map_while(Result::ok)
                    {
                        if let Ok(c) = serde_json::from_str::<CacheLine>(&line) {
                            cache.insert(c.p, (c.s, c.m, c.h));
                        }
                    }
                }
            }
        }
        // Sorted key view: all cache entries under one folder are contiguous, so
        // retaining an unreachable folder's files is a binary-search slice instead
        // of a full 458k-line scan per offline root.
        let mut cache_keys: Vec<(String, &String, &(u64, u64, String))> = cache
            .iter()
            .map(|(p, v)| (path_key(Path::new(p.as_str())), p, v))
            .collect();
        cache_keys.sort_unstable_by(|a, b| a.0.cmp(&b.0));

        struct FolderJob {
            platform: Platform,
            label: Label,
            source: Source,
            dir: PathBuf,
            nested: Vec<PathBuf>,
            group: Option<Arc<str>>,
            nested_keys: Vec<String>,
            prefix: String,
        }
        let jobs: Vec<FolderJob> = self
            .paths
            .folders()
            .into_iter()
            .map(|(platform, label, source, dir)| {
                // A configured folder inside this one is walked on its own (its source
                // and name win), so its files are not counted twice.
                let nested = self.paths.nested_any_in(&dir);
                let group: Option<Arc<str>> =
                    self.paths.name_of(platform, label, &dir).map(Arc::from);
                let nested_keys: Vec<String> = nested.iter().map(|n| path_key(n)).collect();
                let prefix = format!("{}/", path_key(&dir));
                FolderJob {
                    platform,
                    label,
                    source,
                    dir,
                    nested,
                    group,
                    nested_keys,
                    prefix,
                }
            })
            .collect();

        struct FolderOut {
            entries: Vec<(String, Entry)>,
            fresh: Vec<CacheLine>,
            hashed: u64,
            empty: u64,
            offline: bool,
            dir: PathBuf,
            remembered: u64,
            total: u64,
        }

        let run_folder =
            |job: &FolderJob,
             cache: &HashMap<String, (u64, u64, String)>,
             cache_keys: &[(String, &String, &(u64, u64, String))]| {
                let mut out = FolderOut {
                    entries: Vec::new(),
                    fresh: Vec::new(),
                    hashed: 0,
                    empty: 0,
                    offline: false,
                    dir: job.dir.clone(),
                    remembered: 0,
                    total: 0,
                };
                if !dir_is_reachable(&job.dir) {
                    // Not reachable (on another PC, or this is the cloud server): its files
                    // stay counted by hash from the digest cache, and their cache lines stay.
                    out.offline = true;
                    let prefix = job.prefix.as_str();
                    let lo = cache_keys.partition_point(|(k, _, _)| k.as_str() < prefix);
                    let hi =
                        lo + cache_keys[lo..].partition_point(|(k, _, _)| k.starts_with(prefix));
                    for (key, p, (s, m, h)) in cache_keys[lo..hi].iter() {
                        if *s == 0 || h == EMPTY_SHA256 {
                            continue;
                        }
                        if job.nested_keys.iter().any(|n| key_inside(key, n)) {
                            continue;
                        }
                        out.fresh.push(CacheLine {
                            p: p.to_string(),
                            s: *s,
                            m: *m,
                            h: h.to_string(),
                        });
                        let path = PathBuf::from(*p);
                        let ours = is_ours(&path, h);
                        out.entries.push((
                            h.clone(),
                            Entry {
                                platform: job.platform,
                                label: job.label,
                                path,
                                ours,
                                source: job.source,
                                added: *m,
                                group: job.group.clone(),
                                offline: true,
                            },
                        ));
                        out.remembered += 1;
                        out.total += 1;
                    }
                    return out;
                }
                let files = walk_files(&job.dir, &job.nested);
                enum FileOutcome {
                    Skip,
                    Empty,
                    Done {
                        sha: String,
                        line: CacheLine,
                        path: PathBuf,
                        added: u64,
                        hashed: bool,
                    },
                }
                let process_file = |path: &Path| -> FileOutcome {
                    let Ok(meta) = std::fs::metadata(path) else {
                        return FileOutcome::Skip;
                    };
                    let size = meta.len();
                    if size == 0 {
                        return FileOutcome::Empty;
                    }
                    let mtime = unix_secs(meta.modified().ok());
                    let added = match unix_secs(meta.created().ok()) {
                        0 => mtime,
                        c => c,
                    };
                    let key = path.to_string_lossy().into_owned();
                    let (sha, hashed) = match cache.get(&key) {
                        Some((s, m, h)) if *s == size && *m == mtime => (h.clone(), false),
                        _ => match sha256_file(path) {
                            Some(h) => (h, true),
                            None => return FileOutcome::Skip,
                        },
                    };
                    FileOutcome::Done {
                        line: CacheLine {
                            p: key,
                            s: size,
                            m: mtime,
                            h: sha.clone(),
                        },
                        sha,
                        path: path.to_path_buf(),
                        added,
                        hashed,
                    }
                };
                // One large folder used to hash its files on a single thread even
                // though the folder-level workers were idle. Split big folder file
                // lists across up to 2 helper threads and merge in walk order.
                let outcomes: Vec<FileOutcome> = if files.len() >= 256 {
                    let inner = std::thread::available_parallelism()
                        .map(|n| n.get())
                        .unwrap_or(1)
                        .clamp(1, 2);
                    if inner > 1 {
                        let chunk = files.len().div_ceil(inner);
                        let parts: std::sync::Mutex<Vec<(usize, Vec<FileOutcome>)>> =
                            std::sync::Mutex::new(Vec::new());
                        let process_ref = &process_file;
                        std::thread::scope(|s| {
                            for (ci, part) in files.chunks(chunk).enumerate() {
                                let parts = &parts;
                                s.spawn(move || {
                                    let local: Vec<FileOutcome> =
                                        part.iter().map(|p| process_ref(p)).collect();
                                    if let Ok(mut g) = parts.lock() {
                                        g.push((ci, local));
                                    }
                                });
                            }
                        });
                        let mut collected = parts.into_inner().unwrap_or_default();
                        collected.sort_by_key(|(ci, _)| *ci);
                        collected.into_iter().flat_map(|(_, v)| v).collect()
                    } else {
                        files.iter().map(|p| process_file(p)).collect()
                    }
                } else {
                    files.iter().map(|p| process_file(p)).collect()
                };
                for outcome in outcomes {
                    match outcome {
                        FileOutcome::Skip => {}
                        FileOutcome::Empty => out.empty += 1,
                        FileOutcome::Done {
                            sha,
                            line,
                            path,
                            added,
                            hashed,
                        } => {
                            if hashed {
                                out.hashed += 1;
                            }
                            out.fresh.push(line);
                            let ours = is_ours(&path, &sha);
                            out.entries.push((
                                sha,
                                Entry {
                                    platform: job.platform,
                                    label: job.label,
                                    path,
                                    ours,
                                    source: job.source,
                                    added,
                                    group: job.group.clone(),
                                    offline: false,
                                },
                            ));
                            out.total += 1;
                        }
                    }
                }
                out
            };

        let collected: std::sync::Mutex<Vec<(usize, FolderOut)>> =
            std::sync::Mutex::new(Vec::new());
        if !jobs.is_empty() {
            let next = std::sync::atomic::AtomicUsize::new(0);
            let workers = std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(1)
                .min(jobs.len())
                .clamp(1, 4);
            let jobs_ref = &jobs;
            let cache_ref = &cache;
            let cache_keys_ref = &cache_keys;
            let collected_ref = &collected;
            std::thread::scope(|s| {
                for _ in 0..workers {
                    s.spawn(|| {
                        let mut local: Vec<(usize, FolderOut)> = Vec::new();
                        loop {
                            let i = next.fetch_add(1, Ordering::Relaxed);
                            let Some(job) = jobs_ref.get(i) else {
                                break;
                            };
                            local.push((i, run_folder(job, cache_ref, cache_keys_ref)));
                        }
                        if let Ok(mut guard) = collected_ref.lock() {
                            guard.extend(local);
                        }
                    });
                }
            });
        }
        let mut outputs: Vec<Option<FolderOut>> = (0..jobs.len()).map(|_| None).collect();
        for (i, out) in collected.into_inner().unwrap_or_default() {
            if let Some(slot) = outputs.get_mut(i) {
                *slot = Some(out);
            }
        }

        let mut map: HashMap<String, Vec<Entry>> = HashMap::new();
        let mut hashed = 0u64;
        let mut empty = 0u64;
        let mut indexed_total = 0u64;
        for out in outputs.into_iter().flatten() {
            hashed += out.hashed;
            empty += out.empty;
            indexed_total += out.total;
            fresh.extend(out.fresh);
            for (sha, entry) in out.entries {
                map.entry(sha).or_default().push(entry);
            }
            if out.offline {
                eprintln!(
                    "[dataset] {} is not reachable: {} remembered files stay counted (never moved or removed)",
                    out.dir.display(),
                    out.remembered
                );
            } else {
                eprintln!(
                    "[dataset] indexed {} files under {} ({} hashed)",
                    out.total,
                    out.dir.display(),
                    out.hashed
                );
            }
        }
        let cache_changed = hashed > 0
            || fresh.len() != cache.len()
            || fresh.iter().any(|c| match cache.get(&c.p) {
                Some(&(s, m, ref h)) => s != c.s || m != c.m || h != &c.h,
                None => true,
            });
        // First time without snapshot: materialize binary snapshot immediately so next startup is ~1s.
        if !loaded_from_snap
            && !cache_changed
            && !crate::config::is_archive()
            && !crate::config::is_standby()
        {
            if let Ok(conn) = self.open_cache_db() {
                let db_seq = Self::read_db_write_seq(&conn);
                let _ = Self::write_cache_snap(&snap_path, db_seq, &fresh);
            }
        }
        self.indexed_files.store(indexed_total, Ordering::Relaxed);
        (map, fresh, hashed, empty, cache_changed)
    }

    fn finalize_index(
        &self,
        mut map: HashMap<String, Vec<Entry>>,
        fresh: &[CacheLine],
        prune_missing: bool,
        cache_changed: bool,
        timing: Option<(std::time::Instant, u64, u64)>,
    ) {
        if prune_missing {
            for entries in map.values_mut() {
                if entries.len() > 1 {
                    entries.retain(|e| e.offline || e.path.exists());
                }
            }
        }
        // Skip the massive 458K-row DELETE + INSERT rewrite when nothing changed.
        if cache_changed {
            if let Ok(conn) = self.open_cache_db() {
                let mut wrote_seq = None;
                if let Ok(tx) = conn.unchecked_transaction() {
                    let _ = tx.execute("DELETE FROM files", []);
                    if let Ok(mut st) =
                        tx.prepare_cached("INSERT INTO files (p, s, m, h) VALUES (?1, ?2, ?3, ?4)")
                    {
                        for c in fresh {
                            let _ = st.execute(rusqlite::params![c.p, c.s as i64, c.m as i64, c.h]);
                        }
                    }
                    let _ = tx.execute(
                        "INSERT INTO meta (key, value) VALUES ('migrated_jsonl', '1')
                         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                        [],
                    );
                    let seq = Self::bump_db_write_seq(&tx);
                    if tx.commit().is_ok() {
                        wrote_seq = Some(seq);
                    }
                }
                if let Some(seq) = wrote_seq {
                    let _ = Self::write_cache_snap(&self.cache_snap_file(), seq, fresh);
                }
            }
        }
        let removed = if self.remove_dups.load(Ordering::Relaxed) {
            self.remove_duplicates(&mut map)
        } else {
            0
        };
        if removed > 0 {
            eprintln!(
                "[dataset] {removed} duplicate files removed (same content, same platform and label; dataset_moves.jsonl)"
            );
        }
        // Auto-resolve label conflicts: when the same content sits in both a
        // malware-labelled and a clean-labelled folder of one platform, keep the
        // malware copy and move the conflicting clean copy out to the backup
        // folder (same mechanism as duplicate removal). Conservative for AV
        // training and stops the conflict from being reported on every build.
        let resolved_conflicts = if self.remove_dups.load(Ordering::Relaxed) {
            self.resolve_label_conflicts(&mut map)
        } else {
            0
        };
        if resolved_conflicts > 0 {
            eprintln!(
                "[dataset] {resolved_conflicts} clean copy(ies) moved out: same content is malware-labelled (dataset_moves.jsonl)"
            );
        }
        // Conflicts that are left (unreachable/offline copies, or resolution off):
        // the same content under both labels.
        // These can be numerous on a mixed dataset and used to print one line per
        // conflict on every index build (hundreds of lines of log spam). Count
        // them, keep the detailed records in dataset_conflicts.jsonl, and print
        // one summary line with a couple of examples instead.
        self.prune_conflicts();
        let mut existing_conflicts = 0usize;
        let mut conflict_samples: Vec<String> = Vec::new();
        for (sha, entries) in &map {
            for platform in Platform::ALL {
                let mal: Vec<&Entry> = entries
                    .iter()
                    .filter(|e| e.platform == platform && e.label == Label::Malware)
                    .collect();
                let cln: Vec<&Entry> = entries
                    .iter()
                    .filter(|e| e.platform == platform && e.label == Label::Clean)
                    .collect();
                if !mal.is_empty() && !cln.is_empty() {
                    let mut paths: Vec<PathBuf> = mal
                        .iter()
                        .chain(cln.iter())
                        .map(|e| e.path.clone())
                        .collect();
                    paths.sort();
                    paths.dedup();
                    if conflict_samples.len() < 3 {
                        conflict_samples.push(format!(
                            "{} ({})",
                            sha.chars().take(12).collect::<String>(),
                            platform.key()
                        ));
                    }
                    existing_conflicts += 1;
                    self.record_conflict("existing", sha, platform, None, "dataset index", &paths);
                }
            }
        }
        if existing_conflicts > 0 {
            eprintln!(
                "[dataset] {existing_conflicts} label conflict(s): same content under clean and malware folders (details: dataset_conflicts.jsonl; e.g. {})",
                conflict_samples.join(", ")
            );
        }
        let total = self.indexed_files.load(Ordering::Relaxed);
        *self.index.lock().unwrap() = map;
        self.ready.store(true, Ordering::Relaxed);
        if let Some((started, hashed, empty)) = timing {
            eprintln!(
                "[dataset] index ready: {total} files ({hashed} hashed, {} from cache, {empty} empty files skipped) in {:.1}s",
                total.saturating_sub(hashed),
                started.elapsed().as_secs_f64()
            );
        }
        // Human verdicts first: the queued copies then find their files in place.
        let human = std::mem::take(&mut *self.pending_human.lock().unwrap());
        let moved: usize = human
            .iter()
            .map(|(sha, label)| self.apply_human_verdict(sha, *label))
            .sum();
        if moved > 0 {
            eprintln!(
                "[dataset] {moved} files moved to the folder of their human verdict (dataset_moves.jsonl)"
            );
        }
    }

    /// Hashes every file in the configured folders (reusing cached digests), records
    /// the conflicts already in the data, then writes the copies that waited.
    pub fn build_index(&self) {
        let started = std::time::Instant::now();
        let (map, fresh, hashed, empty, cache_changed) = self.scan_index();
        self.finalize_index(
            map,
            &fresh,
            false,
            cache_changed,
            Some((started, hashed, empty)),
        );
    }

    /// Read-only index build for standby mode (no cache rewrite, dedupe, or moves).
    fn build_index_standby(&self) {
        let started = std::time::Instant::now();
        let (map, fresh, hashed, empty, _cache_changed) = self.scan_index();
        let total = self.indexed_files.load(Ordering::Relaxed);
        *self.index.lock().unwrap() = map;
        self.ready.store(true, Ordering::Relaxed);
        *self.standby_fresh.lock().unwrap() = Some(fresh);
        eprintln!(
            "[dataset] standby index ready: {total} files ({hashed} hashed, {} from cache, {empty} empty files skipped) in {:.1}s",
            total.saturating_sub(hashed),
            started.elapsed().as_secs_f64()
        );
    }

    /// Finishes writes deferred during standby (digest cache, dedupe, conflict pruning,
    /// queued human verdicts) after the old server has exited.
    pub fn finalize_takeover(&self) {
        let Some(fresh) = self.standby_fresh.lock().unwrap().take() else {
            return;
        };
        self.ready.store(false, Ordering::Relaxed);
        let map = std::mem::take(&mut *self.index.lock().unwrap());
        self.finalize_index(map, &fresh, true, true, None);
    }

    /// Human verdicts (sha256, verdict) for files that may be in the datasets, e.g.
    /// every completed review at start. Returns how many files were moved (0 while the
    /// index is not ready: they are applied when it is).
    pub fn apply_human_verdicts(&self, verdicts: &[(String, String)]) -> usize {
        let labelled = verdicts
            .iter()
            .filter_map(|(sha, v)| Some((sha.clone(), human_label(v)?)));
        if !self.ready.load(Ordering::Relaxed) {
            let mut g = self.pending_human.lock().unwrap();
            if !self.ready.load(Ordering::Relaxed) {
                g.extend(labelled);
                return 0;
            }
        }
        labelled
            .map(|(sha, label)| self.apply_human_verdict(&sha, label))
            .sum()
    }

    /// A human verdict wins over the dataset folders, without loss and without
    /// duplicates: per platform, one file with this content ends up under the verdict's
    /// label. A file under the other label is moved (not copied) to a folder of the
    /// verdict's label: the folder with the same display name if there is one, else
    /// the first own folder. When that label already has the same content, the copy
    /// under the other label is a duplicate and goes to the backup folder instead
    /// (`backup_dir`; nothing is deleted). The file name is kept (" (2)" etc. when the name is
    /// taken by other content); across drives the copy is checked by SHA-256 before
    /// the original is removed. Each step is a line in `dataset_moves.jsonl`: "moved"
    /// (undo: move `to` back to `from`) or "duplicate_removed" (`from` had the same
    /// content as `duplicate_of`). Returns how many files moved or were removed.
    pub fn apply_human_verdict(&self, sha256: &str, label: Label) -> usize {
        let sha = sha256.to_ascii_uppercase();
        if sha == EMPTY_SHA256 {
            return 0;
        }
        if !self.ready.load(Ordering::Relaxed) {
            let mut g = self.pending_human.lock().unwrap();
            if !self.ready.load(Ordering::Relaxed) {
                g.push((sha, label));
                return 0;
            }
        }
        let mut moved = 0;
        let mut index = self.index.lock().unwrap();
        let Some(entries) = index.get_mut(&sha) else {
            return 0;
        };
        entries.retain(|e| e.offline || e.path.exists());
        let mut i = 0;
        while i < entries.len() {
            // Files of unreachable folders keep their label until their folder is back.
            if entries[i].label != label.other() || entries[i].offline {
                i += 1;
                continue;
            }
            let platform = entries[i].platform;
            // Already under the verdict's label: this copy is a duplicate.
            if let Some(k) = entries
                .iter()
                .position(|x| x.platform == platform && x.label == label && !x.offline)
            {
                let (dup, original) = (entries[i].path.clone(), entries[k].path.clone());
                let backup = match self.to_backup(platform, label.other(), &dup, &sha) {
                    Ok(b) => b,
                    Err(err) => {
                        eprintln!(
                            "[dataset] human verdict {sha}: could not move duplicate {} to the backup folder: {err}",
                            dup.display()
                        );
                        i += 1;
                        continue;
                    }
                };
                let line = serde_json::json!({
                    "time": chrono::Utc::now().to_rfc3339(),
                    "action": "duplicate_removed",
                    "sha256": sha,
                    "platform": platform,
                    "from_label": label.other(),
                    "to_label": label,
                    "from": dup.display().to_string(),
                    "backup": backup.display().to_string(),
                    "duplicate_of": original.display().to_string(),
                    "reason": "human verdict",
                });
                eprintln!(
                    "[dataset] human verdict: {} -> {} (same content as {})",
                    dup.display(),
                    backup.display(),
                    original.display()
                );
                if let Ok(mut f) = std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(self.moves_file())
                {
                    let _ = writeln!(f, "{line}");
                }
                entries.remove(i);
                moved += 1;
                continue;
            }
            let e = &mut entries[i];
            i += 1;
            let Some((dir, source, group)) =
                self.human_target(e.platform, label, e.group.as_deref())
            else {
                eprintln!(
                    "[dataset] human verdict {sha}: no {} folder for {}; {} left in place",
                    label.key(),
                    e.platform.key(),
                    e.path.display()
                );
                continue;
            };
            let Some(name) = e.path.file_name().map(|n| n.to_os_string()) else {
                continue;
            };
            let target = match free_name(&dir, Path::new(&name)) {
                Some(t) => t,
                None => continue,
            };
            if let Err(err) = move_verified(&e.path, &target, &sha) {
                eprintln!(
                    "[dataset] human verdict {sha}: could not move {}: {err}",
                    e.path.display()
                );
                continue;
            }
            let line = serde_json::json!({
                "time": chrono::Utc::now().to_rfc3339(),
                "action": "moved",
                "sha256": sha,
                "platform": e.platform,
                "from_label": e.label,
                "to_label": label,
                "from": e.path.display().to_string(),
                "to": target.display().to_string(),
                "reason": "human verdict",
            });
            eprintln!(
                "[dataset] human verdict: {} -> {}",
                e.path.display(),
                target.display()
            );
            if let Ok(mut f) = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(self.moves_file())
            {
                let _ = writeln!(f, "{line}");
            }
            if let (Ok(meta), Ok(conn)) = (std::fs::metadata(&target), self.open_cache_db()) {
                let p = target.to_string_lossy().into_owned();
                let s = meta.len() as i64;
                let m = unix_secs(meta.modified().ok()) as i64;
                if let Ok(mut st) = conn.prepare_cached(
                    "INSERT INTO files (p, s, m, h) VALUES (?1, ?2, ?3, ?4)
                     ON CONFLICT(p) DO UPDATE SET s = excluded.s, m = excluded.m, h = excluded.h",
                ) {
                    let _ = st.execute(rusqlite::params![p, s, m, sha]);
                }
                Self::bump_db_write_seq(&conn);
            }
            e.ours = is_ours(&target, &sha);
            e.path = target;
            e.label = label;
            e.source = source;
            e.group = group;
            moved += 1;
        }
        drop(index);
        if moved > 0 {
            self.moved_by_human
                .fetch_add(moved as u64, Ordering::Relaxed);
            self.drop_conflicts_for(&sha);
        }
        moved
    }

    /// One file per content, platform and label: the other copies are moved to the
    /// backup folder (`backup_dir`, nothing is deleted; the content stays in the kept one). Kept: a public dataset file first (it would come
    /// back with the next download), then a file with its original name over a
    /// `<SHA256>.<ext>` copy this server wrote, then the oldest. Each removal is a
    /// "duplicate_removed" line in `dataset_moves.jsonl`. Same content under two labels
    /// is a conflict, not a duplicate: left alone (a human verdict settles it).
    /// Same content under Malware and Clean for one platform: keep the malware
    /// entry(ies) and move the clean-labelled copies to the backup folder (never
    /// deleted outright). Unreachable/offline entries are left alone so a
    /// remembered folder is never modified. Returns how many files moved.
    fn resolve_label_conflicts(&self, map: &mut HashMap<String, Vec<Entry>>) -> usize {
        let mut moved = 0usize;
        let mut log = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.moves_file())
            .ok();
        for (sha, entries) in map.iter_mut() {
            for platform in Platform::ALL {
                let mal_path = entries
                    .iter()
                    .find(|e| e.platform == platform && e.label == Label::Malware)
                    .map(|e| e.path.clone());
                let Some(mal_path) = mal_path else { continue };
                if !entries
                    .iter()
                    .any(|e| e.platform == platform && e.label == Label::Clean)
                {
                    continue;
                }
                let mut gone: Vec<usize> = Vec::new();
                for i in 0..entries.len() {
                    let e = &entries[i];
                    if e.platform != platform || e.label != Label::Clean || e.offline {
                        continue;
                    }
                    let dup = e.path.clone();
                    match self.to_backup(platform, Label::Clean, &dup, sha) {
                        Ok(backup) => {
                            if let Some(f) = log.as_mut() {
                                let line = serde_json::json!({
                                    "time": chrono::Utc::now().to_rfc3339(),
                                    "action": "label_conflict_removed",
                                    "sha256": sha,
                                    "platform": platform,
                                    "from_label": "clean",
                                    "to_label": "malware",
                                    "from": dup.display().to_string(),
                                    "backup": backup.display().to_string(),
                                    "duplicate_of": mal_path.display().to_string(),
                                    "reason": "same content in clean and malware folders",
                                });
                                let _ = writeln!(f, "{line}");
                            }
                            gone.push(i);
                        }
                        Err(err) => {
                            eprintln!(
                                "[dataset] could not move conflicting clean copy {} to the backup folder: {err}",
                                dup.display()
                            );
                        }
                    }
                }
                if !gone.is_empty() {
                    gone.sort_unstable_by(|a, b| b.cmp(a));
                    let n = gone.len();
                    for i in gone {
                        entries.remove(i);
                    }
                    moved += n;
                }
            }
        }
        if moved > 0 {
            self.duplicates_removed
                .fetch_add(moved as u64, Ordering::Relaxed);
            self.indexed_files
                .fetch_sub(moved as u64, Ordering::Relaxed);
        }
        moved
    }

    fn remove_duplicates(&self, map: &mut HashMap<String, Vec<Entry>>) -> usize {
        let mut removed = 0;
        let mut log = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.moves_file())
            .ok();
        for (sha, entries) in map.iter_mut() {
            if entries.len() < 2 {
                continue;
            }
            for platform in Platform::ALL {
                for label in Label::ALL {
                    // Remembered files of unreachable folders are never moved.
                    let mut same: Vec<usize> = (0..entries.len())
                        .filter(|&i| {
                            entries[i].platform == platform
                                && entries[i].label == label
                                && !entries[i].offline
                        })
                        .collect();
                    if same.len() < 2 {
                        continue;
                    }
                    same.sort_by_key(|&i| {
                        let e = &entries[i];
                        (
                            e.source != Source::Public,
                            e.ours,
                            e.added,
                            e.path.as_os_str().len(),
                        )
                    });
                    let keep = entries[same[0]].path.clone();
                    let mut gone: Vec<usize> = Vec::new();
                    for &i in &same[1..] {
                        let dup = &entries[i].path;
                        let backup = match self.to_backup(platform, label, dup, sha) {
                            Ok(b) => b,
                            Err(err) => {
                                eprintln!(
                                    "[dataset] could not move duplicate {} to the backup folder: {err}",
                                    dup.display()
                                );
                                continue;
                            }
                        };
                        if let Some(f) = log.as_mut() {
                            let line = serde_json::json!({
                                "time": chrono::Utc::now().to_rfc3339(),
                                "action": "duplicate_removed",
                                "sha256": sha,
                                "platform": platform,
                                "from_label": label,
                                "to_label": label,
                                "from": dup.display().to_string(),
                                "backup": backup.display().to_string(),
                                "duplicate_of": keep.display().to_string(),
                                "reason": "duplicate in dataset",
                            });
                            let _ = writeln!(f, "{line}");
                        }
                        gone.push(i);
                    }
                    removed += gone.len();
                    gone.sort_unstable_by(|a, b| b.cmp(a));
                    for i in gone {
                        entries.remove(i);
                    }
                }
            }
        }
        if removed > 0 {
            self.duplicates_removed
                .fetch_add(removed as u64, Ordering::Relaxed);
            self.indexed_files
                .fetch_sub(removed as u64, Ordering::Relaxed);
        }
        removed
    }

    /// Where a file goes for a human verdict: same platform and label, the folder with
    /// the same display name first, else the first own folder, else the first folder;
    /// only folders that exist here.
    fn human_target(
        &self,
        platform: Platform,
        label: Label,
        group: Option<&str>,
    ) -> Option<(PathBuf, Source, Option<Arc<str>>)> {
        let l = self.paths.list(platform, label);
        let folders: Vec<(&PathBuf, Source, Option<&String>)> =
            l.0.iter()
                .enumerate()
                // Only folders that are here: an unreachable one (another PC, the cloud
                // server) is never created by a move.
                .filter(|(_, (p, _))| !p.as_os_str().is_empty() && p.is_dir())
                .map(|(i, (p, s))| (p, *s, l.1.get(i).and_then(|n| n.as_ref())))
                .collect();
        let pick = group
            .and_then(|g| folders.iter().find(|f| f.2.is_some_and(|n| n == g)))
            .or_else(|| folders.iter().find(|f| f.1 == Source::Own))
            .or_else(|| folders.first())?;
        Some((
            pick.0.clone(),
            pick.1,
            pick.2.map(|n| Arc::from(n.as_str())),
        ))
    }

    /// Backup folder for files taken out of a dataset folder (duplicates): next to the
    /// configured folder they were in, `deleted_from_<folder>_<pe|apk|js>` (e.g.
    /// `usbdosyalar\deleted_from_data2_pe`). Never read by the indexer or the training.
    fn backup_dir(&self, platform: Platform, label: Label, path: &Path) -> PathBuf {
        let root = self
            .paths
            .list(platform, label)
            .0
            .iter()
            .map(|(p, _)| p)
            .filter(|p| !p.as_os_str().is_empty() && is_inside(path, p))
            .max_by_key(|p| p.as_os_str().len())
            .cloned()
            .or_else(|| path.parent().map(Path::to_path_buf))
            .unwrap_or_default();
        let name = root
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "dataset".into());
        let kind = match platform {
            Platform::Windows => "pe",
            Platform::Android => "apk",
            Platform::JavaScript => "js",
        };
        root.parent()
            .unwrap_or(&root)
            .join(format!("{BACKUP_PREFIX}{name}_{kind}"))
    }

    /// Moves a dataset file to its backup folder (nothing is deleted). Returns where.
    fn to_backup(
        &self,
        platform: Platform,
        label: Label,
        path: &Path,
        sha_upper: &str,
    ) -> Result<PathBuf, String> {
        let dir = self.backup_dir(platform, label, path);
        let name = path.file_name().ok_or("no file name")?;
        let target = free_name(&dir, Path::new(name)).ok_or("no free name in the backup folder")?;
        move_verified(path, &target, sha_upper)?;
        Ok(target)
    }

    /// `dataset_moves.jsonl`: files moved to follow a human verdict.
    pub fn moves_file(&self) -> PathBuf {
        self.state_dir.join("dataset_moves.jsonl")
    }

    /// Conflict lines about a hash a human verdict has settled.
    fn drop_conflicts_for(&self, sha: &str) {
        let path = self.conflicts_file();
        let Ok(text) = std::fs::read_to_string(&path) else {
            return;
        };
        let kept: Vec<&str> = text
            .lines()
            .filter(|l| {
                !serde_json::from_str::<serde_json::Value>(l).is_ok_and(|v| {
                    v["sha256"]
                        .as_str()
                        .is_some_and(|h| h.eq_ignore_ascii_case(sha))
                })
            })
            .collect();
        if kept.len() != text.lines().count() {
            let mut out = kept.join("\n");
            if !out.is_empty() {
                out.push('\n');
            }
            let _ = std::fs::write(&path, out);
        }
    }

    fn record_conflict(
        &self,
        kind: &str,
        sha: &str,
        platform: Platform,
        wanted: Option<Label>,
        source: &str,
        paths: &[PathBuf],
    ) {
        self.conflicts.fetch_add(1, Ordering::Relaxed);
        // Never print the same path twice (a duplicate config entry used to show
        // the path four times in the conflict line).
        let mut file_list: Vec<String> = Vec::new();
        for p in paths {
            let text = p.display().to_string();
            if !file_list.contains(&text) {
                file_list.push(text);
            }
        }
        let line = serde_json::json!({
            "time": chrono::Utc::now().to_rfc3339(),
            "kind": kind,
            "sha256": sha,
            "platform": platform,
            "wanted_label": wanted,
            "source": source,
            "files": file_list,
        });
        // Per-conflict "existing" lines were hundreds of log lines per build; the
        // caller prints one summary instead. Human-verdict conflicts still log.
        if kind != "existing" {
            eprintln!("[dataset] label conflict ({kind}) {sha}: {}", line["files"]);
        }
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.conflicts_file())
        {
            let _ = writeln!(f, "{line}");
        }
    }
}

fn platform_idx(p: Platform) -> usize {
    match p {
        Platform::Windows => 0,
        Platform::Android => 1,
        Platform::JavaScript => 2,
    }
}

fn label_idx(l: Label) -> usize {
    match l {
        Label::Malware => 0,
        Label::Clean => 1,
    }
}

fn unix_secs(t: Option<std::time::SystemTime>) -> u64 {
    t.and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_secs())
}

fn now_secs() -> u64 {
    unix_secs(Some(std::time::SystemTime::now()))
}

/// `<SHA256>.<ext>` named after its own content: a copy this server wrote.
/// `dir/name`, or `dir/stem (2).ext`, `(3)`, ... when the name is taken (nothing is
/// ever overwritten).
fn free_name(dir: &Path, name: &Path) -> Option<PathBuf> {
    std::fs::create_dir_all(dir).ok()?;
    let first = dir.join(name);
    if !first.exists() {
        return Some(first);
    }
    let stem = name.file_stem()?.to_string_lossy().into_owned();
    let ext = name
        .extension()
        .map(|e| format!(".{}", e.to_string_lossy()))
        .unwrap_or_default();
    (2..10_000)
        .map(|n| dir.join(format!("{stem} ({n}){ext}")))
        .find(|p| !p.exists())
}

/// Moves `from` to `to` without losing it: a rename, or across drives a copy that is
/// checked (SHA-256) before the original is removed. If the original cannot be removed
/// both copies stay.
fn move_verified(from: &Path, to: &Path, sha_upper: &str) -> Result<(), String> {
    if std::fs::rename(from, to).is_ok() {
        return Ok(());
    }
    std::fs::copy(from, to).map_err(|e| e.to_string())?;
    match sha256_file(to) {
        Some(h) if h.eq_ignore_ascii_case(sha_upper) => {
            if let Err(e) = std::fs::remove_file(from) {
                eprintln!(
                    "[dataset] copied to {} but could not remove {}: {e}",
                    to.display(),
                    from.display()
                );
            }
            Ok(())
        }
        _ => {
            let _ = std::fs::remove_file(to);
            Err("the copy does not match the original".into())
        }
    }
}

fn is_ours(path: &Path, sha_upper: &str) -> bool {
    path.file_stem()
        .and_then(|s| s.to_str())
        .is_some_and(|s| s.eq_ignore_ascii_case(sha_upper))
}

pub(crate) fn sha256_file(path: &Path) -> Option<String> {
    use hex::ToHex;
    use sha2::Digest;
    let mut f = std::fs::File::open(path).ok()?;
    let mut h = sha2::Sha256::new();
    let mut buf = vec![0u8; 1024 * 1024];
    loop {
        let n = f.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Some(h.finalize().encode_hex_upper::<String>())
}

/// Is `dir` a reachable folder? A dead mapped drive / sleeping USB root can block
/// the filesystem call for many seconds; probe it on a short-lived helper thread
/// and treat no answer within 3 s as offline. A timed-out probe thread is detached
/// (it unblocks whenever the OS gives up); it never holds anything the index needs.
fn dir_is_reachable(dir: &Path) -> bool {
    let d = dir.to_path_buf();
    let (tx, rx) = std::sync::mpsc::channel();
    let spawned = std::thread::Builder::new()
        .name("dataset-probe".into())
        .spawn(move || {
            let _ = tx.send(d.is_dir());
        });
    if spawned.is_err() {
        return dir.is_dir();
    }
    matches!(rx.recv_timeout(std::time::Duration::from_secs(3)), Ok(true))
}

/// Regular files under `dir` (not following links), skipping our `.part` temp files.
/// Files under `dir`. Folders whose name starts with `.` (`.cache`, `.git`, ...) and the
/// `skip` folders (configured folders nested in this one) are not entered.
pub(crate) fn walk_files(dir: &Path, skip: &[PathBuf]) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&d) else {
            continue;
        };
        for e in rd.flatten() {
            let Ok(ft) = e.file_type() else { continue };
            let p = e.path();
            if ft.is_dir() {
                let n = e.file_name().to_string_lossy().to_ascii_lowercase();
                if n.starts_with('.')
                    || n.starts_with(BACKUP_PREFIX)
                    || skip.iter().any(|s| same_path(s, &p))
                {
                    continue;
                }
                stack.push(p);
            } else if ft.is_file() && !p.extension().is_some_and(|x| x == "part") {
                out.push(p);
            }
        }
    }
    out
}

/// Path text for comparisons: `/` separators, no trailing one, lower case (Windows
/// paths are case-insensitive).
fn path_key(p: &Path) -> String {
    p.to_string_lossy()
        .replace('\\', "/")
        .trim_end_matches('/')
        .to_lowercase()
}

fn same_path(a: &Path, b: &Path) -> bool {
    path_key(a) == path_key(b)
}

/// `child` is a folder strictly inside `parent`.
fn is_inside(child: &Path, parent: &Path) -> bool {
    let (c, p) = (path_key(child), path_key(parent));
    key_inside(&c, &p)
}

/// String form of `is_inside` for already-normalized keys (`path_key` outputs):
/// `key` is strictly inside `parent_key`.
fn key_inside(key: &str, parent_key: &str) -> bool {
    !parent_key.is_empty()
        && key.len() > parent_key.len() + 1
        && key.starts_with(parent_key)
        && key.as_bytes()[parent_key.len()] == b'/'
}

/// Label from an analyst verdict (`suspicious` and the rest are not labels).
pub fn human_label(verdict: &str) -> Option<Label> {
    match verdict {
        "malicious" => Some(Label::Malware),
        "clean" => Some(Label::Clean),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pe(tag: u8) -> Vec<u8> {
        let mut d = vec![0u8; 0x100];
        d[..2].copy_from_slice(b"MZ");
        d[0x3c] = 0x80;
        d[0x80..0x84].copy_from_slice(b"PE\0\0");
        d[0xF0] = tag;
        d
    }

    fn sha(data: &[u8]) -> String {
        use hex::ToHex;
        use sha2::Digest;
        sha2::Sha256::digest(data).encode_hex_upper::<String>()
    }

    fn setup(name: &str) -> (PathBuf, Dataset) {
        let root =
            std::env::temp_dir().join(format!("multron_dataset_{name}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("mal")).unwrap();
        std::fs::create_dir_all(root.join("clean")).unwrap();
        std::fs::create_dir_all(root.join("state")).unwrap();
        let paths = DatasetPaths {
            windows_malware: FolderList::own(root.join("mal")),
            windows_clean: FolderList::own(root.join("clean")),
            ..Default::default()
        };
        let ds = Dataset::new(paths, root.join("state"));
        (root, ds)
    }

    #[test]
    fn existing_conflicts_are_reported() {
        let (root, ds) = setup("queue");
        let a = pe(6);
        std::fs::write(root.join("mal").join("m.exe"), &a).unwrap();
        std::fs::write(root.join("clean").join("c.exe"), &a).unwrap();
        ds.build_index();
        assert_eq!(
            ds.status().conflicts,
            0,
            "same content under both labels is auto-resolved (clean copy moved out)"
        );
        assert!(root.join("mal").join("m.exe").exists());
        assert!(!root.join("clean").join("c.exe").exists());
        // The SQLite digest cache lets a second index reuse the hashes.
        let db = rusqlite::Connection::open(root.join("state").join("dataset_index.db")).unwrap();
        let count: i64 = db
            .query_row("SELECT COUNT(*) FROM files", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 2);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn old_config_format_is_own() {
        let p: DatasetPaths = serde_json::from_str(
            r#"{ "windows_malware": "C:\\data\\mal", "android_clean": null }"#,
        )
        .unwrap();
        assert_eq!(p.windows_malware, FolderList::own("C:\\data\\mal"));
        assert_eq!(p.android_clean, FolderList::default());
        assert_eq!(
            p.folders(),
            vec![(
                Platform::Windows,
                Label::Malware,
                Source::Own,
                PathBuf::from("C:\\data\\mal")
            )]
        );
        assert!(p.any());
    }

    #[test]
    fn new_config_format_sources_and_several_folders() {
        let p: DatasetPaths = serde_json::from_str(
            r#"{
                "windows_malware": [
                    { "path": "pub1", "source": "public" },
                    "own1",
                    { "path": "own2" },
                    { "path": "pub2", "source": "public" },
                    "own1"
                ],
                "windows_clean": { "path": "c", "source": "own" },
                "javascript_clean": [{ "path": "jp", "source": "public" }]
            }"#,
        )
        .unwrap();
        let mal: Vec<_> = p
            .folders()
            .into_iter()
            .filter(|f| f.1 == Label::Malware)
            .map(|f| (f.2, f.3))
            .collect();
        assert_eq!(
            mal,
            vec![
                (Source::Public, PathBuf::from("pub1")),
                (Source::Own, PathBuf::from("own1")),
                (Source::Own, PathBuf::from("own2")),
                (Source::Public, PathBuf::from("pub2")),
            ],
            "a folder listed twice is walked once"
        );
        // Copies go to the first own folder, never to a public one.
        assert!(
            serde_json::from_str::<DatasetPaths>(
                r#"{ "windows_malware": { "path": "x", "source": "mine" } }"#
            )
            .is_err()
        );
    }

    /// own + public folders for windows malware / clean and an own android folder.
    fn setup_sources(name: &str) -> (PathBuf, Dataset) {
        let root =
            std::env::temp_dir().join(format!("multron_dataset_{name}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for d in [
            "mal_own",
            "mal_pub",
            "mal_pub2",
            "clean_own",
            "clean_pub",
            "apk_own",
            "state",
        ] {
            std::fs::create_dir_all(root.join(d)).unwrap();
        }
        let paths = DatasetPaths {
            windows_malware: FolderList(
                vec![
                    (root.join("mal_pub"), Source::Public),
                    (root.join("mal_own"), Source::Own),
                    (root.join("mal_pub2"), Source::Public),
                ],
                vec![None; 3],
            ),
            windows_clean: FolderList(
                vec![
                    (root.join("clean_own"), Source::Own),
                    (root.join("clean_pub"), Source::Public),
                ],
                vec![None; 2],
            ),
            android_malware: FolderList::own(root.join("apk_own")),
            ..Default::default()
        };
        let ds = Dataset::new(paths, root.join("state"));
        (root, ds)
    }

    fn counts(st: &PublicStats, platform: &str, label: &str) -> (u64, u64, u64, u64) {
        let c = &st.cells[platform][label];
        (
            c.counts.own_only,
            c.counts.public_only,
            c.counts.both,
            c.total,
        )
    }

    #[test]
    fn stats_count_every_hash_once() {
        let (root, ds) = setup_sources("stats");
        ds.remove_dups.store(false, Ordering::Relaxed); // counts copies on purpose
        let (a, b, c, d) = (pe(10), pe(11), pe(12), pe(13));
        // a: own + public malware (and twice in own, under two names) -> both.
        std::fs::write(root.join("mal_own").join("a1.exe"), &a).unwrap();
        std::fs::write(root.join("mal_own").join("a2.bin"), &a).unwrap();
        std::fs::write(root.join("mal_pub").join("a.exe"), &a).unwrap();
        // b: two public malware folders -> public only.
        std::fs::write(root.join("mal_pub").join("b.exe"), &b).unwrap();
        std::fs::write(root.join("mal_pub2").join("b.exe"), &b).unwrap();
        // c: own clean, public malware -> per label one side, all labels both.
        std::fs::write(root.join("clean_own").join("c.exe"), &c).unwrap();
        std::fs::write(root.join("mal_pub").join("c.exe"), &c).unwrap();
        // d: android own.
        std::fs::write(root.join("apk_own").join("d.apk"), &d).unwrap();
        assert!(ds.public_stats(&[]).is_none(), "nothing before the index");
        ds.build_index();
        let st = ds.public_stats(&[]).unwrap();
        assert_eq!(counts(&st, "windows", "malware"), (0, 2, 1, 3));
        assert_eq!(counts(&st, "windows", "clean"), (1, 0, 0, 1));
        assert_eq!(counts(&st, "windows", "all"), (0, 1, 2, 3));
        assert_eq!(counts(&st, "android", "malware"), (1, 0, 0, 1));
        assert_eq!(counts(&st, "android", "clean"), (0, 0, 0, 0));
        assert_eq!(counts(&st, "javascript", "all"), (0, 0, 0, 0));
        assert_eq!(counts(&st, "all", "malware"), (1, 2, 1, 4));
        assert_eq!(counts(&st, "all", "clean"), (1, 0, 0, 1));
        assert_eq!(counts(&st, "all", "all"), (1, 1, 2, 4));
        assert_eq!(st.cells.len(), 4);
        assert!(st.cells.values().all(|m| m.len() == 3));

        // A file put by hand in an own folder is "own": e becomes own only.
        let e = pe(14);
        std::fs::write(root.join("mal_own").join("e.exe"), &e).unwrap();
        ds.build_index();
        assert_eq!(
            counts(&ds.public_stats(&[]).unwrap(), "windows", "malware"),
            (1, 2, 1, 4)
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn stats_daily_last_30_days() {
        let (root, ds) = setup_sources("daily");
        ds.remove_dups.store(false, Ordering::Relaxed); // counts copies on purpose
        std::fs::write(root.join("mal_own").join("a.exe"), pe(20)).unwrap();
        std::fs::write(root.join("mal_pub").join("a.exe"), pe(20)).unwrap();
        std::fs::write(root.join("clean_pub").join("b.exe"), pe(21)).unwrap();
        ds.build_index();
        let now = now_secs();
        let st = ds.public_stats_at(now, &[]);
        let cell = &st.cells["all"]["all"];
        assert_eq!(st.days, STATS_DAYS);
        assert_eq!(cell.daily.len(), STATS_DAYS);
        let today = chrono::DateTime::from_timestamp(now as i64, 0)
            .unwrap()
            .format("%Y-%m-%d")
            .to_string();
        let last = cell.daily.last().unwrap();
        assert_eq!(last.date, today, "newest day last");
        assert_eq!(
            (
                last.counts.own_only,
                last.counts.public_only,
                last.counts.both
            ),
            (0, 1, 1)
        );
        assert!(
            cell.daily[..STATS_DAYS - 1]
                .iter()
                .all(|d| d.counts.total() == 0)
        );
        assert!(cell.daily.windows(2).all(|w| w[0].date < w[1].date));
        // 40 days later: the totals stay, the files are out of the window.
        let later = ds.public_stats_at(now + 40 * 86_400, &[]);
        assert_eq!(later.cells["all"]["all"].total, 2);
        assert!(
            later.cells["all"]["all"]
                .daily
                .iter()
                .all(|d| d.counts.total() == 0)
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn stats_json_has_no_paths_names_or_hashes() {
        let (root, ds) = setup_sources("leak");
        let a = pe(30);
        std::fs::write(root.join("mal_own").join("secret_name.exe"), &a).unwrap();
        std::fs::write(root.join("clean_pub").join("other_secret.exe"), pe(31)).unwrap();
        ds.build_index();
        let json = serde_json::to_string(&ds.public_stats(&[]).unwrap()).unwrap();
        let root_s = root.to_string_lossy();
        assert!(!json.contains(root_s.as_ref()));
        for needle in [
            "secret_name",
            "other_secret",
            "mal_own",
            "clean_pub",
            "multron_dataset",
            ".exe",
        ] {
            assert!(!json.contains(needle), "{needle} leaked");
        }
        assert!(!json.contains(&sha(&a)) && !json.contains(&sha(&a).to_ascii_lowercase()));
        // Only counts, dates and the fixed keys.
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        let cell = &v["cells"]["windows"]["malware"];
        let mut keys: Vec<&str> = cell
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort();
        assert_eq!(
            keys,
            [
                "both",
                "daily",
                "own_only",
                "public_only",
                "total",
                "users_only"
            ]
        );
        let mut day_keys: Vec<&str> = cell["daily"][0]
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        day_keys.sort();
        assert_eq!(
            day_keys,
            ["both", "date", "own_only", "public_only", "users_only"]
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn nested_folder_keeps_its_own_source_and_name_and_dot_folders_are_skipped() {
        let root =
            std::env::temp_dir().join(format!("multron_dataset_nested_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let benign = root.join("dataset").join("benign");
        let fdroid = benign.join("F-Droid");
        for d in [
            benign.join("Play"),
            fdroid.join("repo"),
            fdroid.join(".cache"),
            benign.join(".git"),
            root.join("state"),
        ] {
            std::fs::create_dir_all(d).unwrap();
        }
        let json = serde_json::json!({
            "android_clean": [
                { "path": benign, "source": "own", "name": "Own benign" },
                { "path": fdroid, "source": "public", "name": "F-Droid" }
            ]
        });
        let paths: DatasetPaths = serde_json::from_value(json).unwrap();
        assert_eq!(
            paths
                .name_of(Platform::Android, Label::Clean, &fdroid)
                .as_deref(),
            Some("F-Droid")
        );
        assert_eq!(
            paths.nested_in(Platform::Android, Label::Clean, &benign),
            vec![fdroid.clone()]
        );
        assert!(
            paths
                .nested_in(Platform::Android, Label::Clean, &fdroid)
                .is_empty()
        );
        std::fs::write(benign.join("Play").join("a.apk"), pe(40)).unwrap();
        std::fs::write(fdroid.join("repo").join("b.apk"), pe(41)).unwrap();
        // Same content in both: own and public -> "both", counted once per group.
        std::fs::write(benign.join("Play").join("c.apk"), pe(42)).unwrap();
        std::fs::write(fdroid.join("repo").join("c.apk"), pe(42)).unwrap();
        // Hidden folders are never read.
        std::fs::write(fdroid.join(".cache").join("x.apk"), pe(43)).unwrap();
        std::fs::write(benign.join(".git").join("y.apk"), pe(44)).unwrap();
        let ds = Dataset::new(paths, root.join("state"));
        ds.remove_dups.store(false, Ordering::Relaxed); // counts copies on purpose
        ds.build_index();
        let st = ds.public_stats(&[]).unwrap();
        assert_eq!(
            counts(&st, "android", "clean"),
            (1, 1, 1, 3),
            "F-Droid files are public, not 'both'"
        );
        assert_eq!(
            ds.status().indexed_files,
            4,
            "each file indexed once; .cache / .git skipped"
        );
        let g = |name: &str| st.groups[name]["android"]["clean"].total;
        assert_eq!((g("Own benign"), g("F-Droid")), (2, 2));
        assert_eq!(st.groups["F-Droid"]["all"]["all"].total, 2);
        assert_eq!(
            st.groups["F-Droid"]["android"]["clean"].daily.len(),
            STATS_DAYS
        );
        assert!(
            !st.groups["F-Droid"].contains_key("windows"),
            "empty filters are left out"
        );
        let json = serde_json::to_string(&st).unwrap();
        assert!(
            !json.contains("dataset") && !json.contains("repo"),
            "names only, never paths"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn files_from_users_join_the_totals_once() {
        let (root, ds) = setup_sources("users");
        let (a, b) = (pe(30), pe(31));
        std::fs::write(root.join("mal_own").join("a.exe"), &a).unwrap();
        ds.build_index();
        let now = now_secs();
        let first_seen = chrono::DateTime::from_timestamp(now as i64, 0)
            .unwrap()
            .to_rfc3339();
        let users = vec![
            // Already in the own malware folder: not counted again.
            UserFile::new(&sha(&a), "malicious", &["a.exe"], &first_seen),
            UserFile::new(
                &sha(&b).to_ascii_lowercase(),
                "malicious",
                &["b.dll"],
                &first_seen,
            ),
            UserFile::new(&sha(&b), "malicious", &["b.dll"], &first_seen),
            UserFile::new(&"C".repeat(64), "unknown", &["photo.jpg"], &first_seen),
            UserFile::new(&"D".repeat(64), "clean", &["app.apk"], "not a date"),
        ];
        let st = ds.public_stats_at(now, &users);
        let c = |p: &str, l: &str| {
            (
                st.cells[p][l].counts.own_only,
                st.cells[p][l].counts.users_only,
                st.cells[p][l].total,
            )
        };
        assert_eq!(
            c("windows", "malware"),
            (1, 1, 2),
            "a once (own), b once (users)"
        );
        assert_eq!(
            c("all", "all"),
            (1, 3, 4),
            "unknown and unnamed platforms count under all"
        );
        assert_eq!(c("android", "clean"), (0, 1, 1));
        assert_eq!(c("android", "malware"), (0, 0, 0));
        assert_eq!(
            st.cells["all"]["all"]
                .daily
                .last()
                .unwrap()
                .counts
                .users_only,
            2,
            "today; the bad date is not"
        );
        assert_eq!(
            st.groups[USERS_GROUP]["all"]["all"].total, 4,
            "the users group has every hash they sent"
        );
        assert_eq!(st.groups[USERS_GROUP]["windows"]["malware"].total, 2);
        assert_eq!(platform_of_name("Setup.EXE"), Some(Platform::Windows));
        assert_eq!(platform_of_name("readme"), None);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn archived_files_count_as_own_once_and_stay_after_deletion() {
        let (root, ds) = setup_sources("archived");
        let (a, b) = (pe(40), pe(41));
        std::fs::write(root.join("clean_own").join("a.exe"), &a).unwrap();
        ds.build_index();
        let now = now_secs();
        let first_seen = chrono::DateTime::from_timestamp(now as i64, 0)
            .unwrap()
            .to_rfc3339();
        let arch = |sha: String| ArchivedSample {
            sha256: sha,
            platform: Platform::Windows,
            label: Label::Clean,
            added: now,
            group: r"usbdosyalar\clean".into(),
        };
        // a is also in the own clean folder; b exists only in the archive index (deleted from disk).
        let archived = vec![arch(sha(&a)), arch(sha(&b).to_ascii_lowercase())];
        // Both were uploaded by users too: counted once, not as users_only.
        let users = vec![
            UserFile::new(&sha(&a), "clean", &["a.exe"], &first_seen),
            UserFile::new(&sha(&b), "clean", &["b.exe"], &first_seen),
        ];
        let st = ds.public_stats_full(now, &users, &archived);
        let c = &st.cells["windows"]["clean"];
        assert_eq!((c.counts.own_only, c.counts.users_only, c.total), (2, 0, 2));
        assert_eq!(st.groups[r"usbdosyalar\clean"]["windows"]["clean"].total, 2);
        assert_eq!(st.groups[r"usbdosyalar\clean"]["all"]["all"].total, 2);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn empty_files_are_not_samples_or_conflicts() {
        let (root, ds) = setup_sources("empty");
        std::fs::write(root.join("mal_own").join("x.vir"), b"").unwrap();
        std::fs::write(root.join("clean_own").join("y.efi"), b"").unwrap();
        std::fs::write(root.join("state").join("dataset_conflicts.jsonl"), format!(
            "{{\"kind\":\"existing\",\"sha256\":\"{EMPTY_SHA256}\"}}\n{{\"kind\":\"label\",\"sha256\":\"AB\"}}\n"
        )).unwrap();
        ds.build_index();
        assert_eq!(ds.status().indexed_files, 0);
        assert_eq!(
            ds.status().conflicts,
            0,
            "two empty files under both labels are no conflict"
        );
        let left = ds.recent_conflicts(10);
        assert_eq!(
            left.len(),
            1,
            "old empty-file line pruned, label conflict kept"
        );
        assert_eq!(left[0]["sha256"], "AB");
        let users = [UserFile::new(
            &EMPTY_SHA256.to_ascii_lowercase(),
            "unknown",
            &[] as &[&str],
            "",
        )];
        assert_eq!(
            ds.public_stats(&users).unwrap().cells["all"]["all"].total,
            0
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn human_verdict_moves_the_file_to_its_label_without_loss() {
        let (root, ds) = setup_sources("human");
        ds.remove_dups.store(false, Ordering::Relaxed); // counts copies on purpose
        let a = pe(40);
        // Same content: two files in the public malware folders, one name already
        // taken in the own clean folder (different content).
        std::fs::write(root.join("mal_pub").join("x.exe"), &a).unwrap();
        std::fs::write(root.join("mal_pub2").join("y.exe"), &a).unwrap();
        std::fs::write(root.join("clean_own").join("x.exe"), pe(41)).unwrap();
        std::fs::write(
            root.join("state").join("dataset_conflicts.jsonl"),
            format!("{{\"kind\":\"label\",\"sha256\":\"{}\"}}\n", sha(&a)),
        )
        .unwrap();
        // Before the index: queued, applied when it is ready.
        assert_eq!(
            ds.apply_human_verdicts(&[(sha(&a).to_ascii_lowercase(), "clean".into())]),
            0
        );
        ds.build_index();
        assert!(
            !root.join("mal_pub").join("x.exe").exists()
                && !root.join("mal_pub2").join("y.exe").exists()
        );
        assert_eq!(
            std::fs::read(root.join("clean_own").join("x (2).exe")).unwrap(),
            a,
            "name taken: suffixed, not overwritten"
        );
        assert!(
            !root.join("clean_own").join("y.exe").exists(),
            "second copy: a duplicate, removed"
        );
        assert_eq!(
            std::fs::read(root.join("clean_own").join("x.exe")).unwrap(),
            pe(41)
        );
        let clean_files = std::fs::read_dir(root.join("clean_own")).unwrap().count();
        assert_eq!(clean_files, 2, "exactly one file per content");
        assert_eq!(ds.status().moved_by_human, 2);
        assert!(
            ds.recent_conflicts(10).is_empty(),
            "settled conflict removed"
        );
        let moves = std::fs::read_to_string(ds.moves_file()).unwrap();
        assert_eq!(moves.lines().count(), 2);
        assert!(
            moves.contains("\"action\":\"moved\"")
                && moves.contains("\"action\":\"duplicate_removed\"")
                && moves.contains("duplicate_of")
        );
        let st = ds.public_stats(&[]).unwrap();
        assert_eq!(st.cells["windows"]["malware"].total, 0);
        assert_eq!(
            st.cells["windows"]["clean"].counts.own_only, 2,
            "x.exe (41) and the moved content"
        );
        // Again, or "suspicious": nothing to do.
        assert_eq!(ds.apply_human_verdict(&sha(&a), Label::Clean), 0);
        assert_eq!(
            ds.apply_human_verdicts(&[(sha(&a), "suspicious".into())]),
            0
        );
        // Flipped back to malware: the one file moves to the own malware folder.
        assert_eq!(ds.apply_human_verdict(&sha(&a), Label::Malware), 1);
        assert_eq!(
            std::fs::read(root.join("mal_own").join("x (2).exe")).unwrap(),
            a
        );
        // Content already under both labels: build_index auto-resolves by keeping malware
        // and moving clean out, so flipping the malware copy to clean moves `m.exe`.
        let (root2, ds2) = setup_sources("human2");
        std::fs::write(root2.join("mal_own").join("m.exe"), &a).unwrap();
        std::fs::write(root2.join("clean_own").join("c.exe"), &a).unwrap();
        ds2.build_index();
        assert!(root2.join("mal_own").join("m.exe").exists());
        assert!(!root2.join("clean_own").join("c.exe").exists());
        assert_eq!(ds2.apply_human_verdict(&sha(&a), Label::Clean), 1);
        assert!(!root2.join("mal_own").join("m.exe").exists());
        assert_eq!(
            std::fs::read(root2.join("clean_own").join("m.exe")).unwrap(),
            a,
            "moved malware copy now sits in clean_own"
        );
        assert_eq!(
            std::fs::read_dir(root2.join("clean_own")).unwrap().count(),
            1
        );
        let _ = std::fs::remove_dir_all(&root2);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn copies_of_the_same_content_are_removed_once_indexed() {
        let (root, ds) = setup_sources("dups");
        let (a, b, c) = (pe(50), pe(51), pe(52));
        // a: twice in own (original names), once public -> the public one stays.
        std::fs::write(root.join("mal_own").join("Trojan.A.vir"), &a).unwrap();
        std::fs::write(root.join("mal_own").join("Bazaar.A.vir"), &a).unwrap();
        std::fs::write(root.join("mal_pub").join("a.exe"), &a).unwrap();
        // b: an original name and a <SHA>.exe copy the server wrote -> the original stays.
        std::fs::write(root.join("mal_own").join("original.exe"), &b).unwrap();
        std::fs::write(root.join("mal_own").join(format!("{}.exe", sha(&b))), &b).unwrap();
        // c: under both labels -> auto-resolved: malware copy stays, clean copy moved out.
        std::fs::write(root.join("mal_own").join("c.exe"), &c).unwrap();
        std::fs::write(root.join("clean_own").join("c.exe"), &c).unwrap();
        ds.build_index();
        assert!(root.join("mal_pub").join("a.exe").exists());
        assert!(
            !root.join("mal_own").join("Trojan.A.vir").exists()
                && !root.join("mal_own").join("Bazaar.A.vir").exists()
        );
        assert!(root.join("mal_own").join("original.exe").exists());
        assert!(
            !root
                .join("mal_own")
                .join(format!("{}.exe", sha(&b)))
                .exists()
        );
        assert!(
            root.join("mal_own").join("c.exe").exists()
                && !root.join("clean_own").join("c.exe").exists()
        );
        assert_eq!(ds.status().duplicates_removed, 4);
        assert_eq!(ds.status().indexed_files, 3);
        let log = std::fs::read_to_string(ds.moves_file()).unwrap();
        assert_eq!(
            log.lines()
                .filter(|l| l.contains("\"action\":\"duplicate_removed\""))
                .count(),
            3
        );
        assert!(log.contains("Trojan.A.vir") && log.contains("duplicate_of"));
        assert_eq!(
            counts(&ds.public_stats(&[]).unwrap(), "windows", "malware"),
            (2, 1, 0, 3)
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn unreachable_folders_stay_counted_and_untouched() {
        let (root, ds) = setup_sources("offline");
        let (a, b) = (pe(60), pe(61));
        std::fs::write(root.join("mal_own").join("a.vir"), &a).unwrap();
        std::fs::write(root.join("mal_own").join("b.vir"), &b).unwrap();
        ds.build_index();
        assert_eq!(
            counts(&ds.public_stats(&[]).unwrap(), "windows", "malware").3,
            2
        );
        // The folder goes away (another PC / the cloud server); a copy of b shows up in
        // a reachable folder of the same label.
        std::fs::rename(root.join("mal_own"), root.join("moved_away")).unwrap();
        std::fs::write(root.join("mal_pub").join("b_copy.vir"), &b).unwrap();
        let paths = ds.paths.clone();
        let again = Dataset::new(paths.clone(), root.join("state"));
        again.build_index();
        assert_eq!(
            counts(&again.public_stats(&[]).unwrap(), "windows", "malware").3,
            2,
            "a and b still counted"
        );
        assert!(
            root.join("mal_pub").join("b_copy.vir").exists(),
            "a remembered file never makes a reachable one a duplicate"
        );
        // A human verdict never moves a remembered file, and never creates its folder.
        assert_eq!(again.apply_human_verdict(&sha(&a), Label::Clean), 0);
        assert!(!root.join("mal_own").exists());
        // Still remembered after another start (the cache keeps the lines).
        let third = Dataset::new(paths, root.join("state"));
        third.build_index();
        assert_eq!(
            counts(&third.public_stats(&[]).unwrap(), "windows", "malware").3,
            2
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn path_nesting_is_case_and_separator_insensitive() {
        assert!(is_inside(
            Path::new("C:\\Data\\Benign\\F-Droid"),
            Path::new("c:/data/benign/")
        ));
        assert!(!is_inside(
            Path::new("C:\\Data\\Benign2"),
            Path::new("C:\\Data\\Benign")
        ));
        assert!(!is_inside(
            Path::new("C:\\Data\\Benign"),
            Path::new("C:\\Data\\Benign")
        ));
        assert!(same_path(
            Path::new("C:\\Data\\x\\"),
            Path::new("c:/data/X")
        ));
    }
}
