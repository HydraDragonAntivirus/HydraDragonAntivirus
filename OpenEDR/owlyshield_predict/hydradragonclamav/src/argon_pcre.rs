//! Argon / Vectorscan PCRE acceleration ported to pure Rust from ClamAV PR #1:
//!   https://github.com/wmetcalf/clamav/pull/1 (`0476b6103`)
//!   Upstream files:
//!   - `libclamav/argon_matcher.c` (`portable_regex`, `cli_argon_compile_regex`)
//!   - `libclamav/argon_pcre_vectorscan.c` (`cli_argon_pcre_vectorscan_compile`,
//!     `cli_argon_pcre_vectorscan_candidates`, alias deduplication, retry loop)
//!   - `libclamav/matcher-pcre.c` (`build_pcre_vectorscan_gate`,
//!     `build_pcre_atom_gate`, `pcre_container_miss`, width guard)
//!
//! Three pure-Rust PCRE optimizations work together while keeping ClamAV's
//! exact verdict semantics and alert ordering:
//! 1. [`PortableByteRegex`]: fixed-width ASCII literal/class regexes (`<= 64`
//!    width, `<= 256` pattern length, only `i`/`s` flags) run directly via an
//!    anchored linear byte matcher without compiling a `regex::bytes::Regex`.
//! 2. PCRE required-literal `daachorse` gate (`build_pcre_atom_gate` equivalent):
//!    extracts guaranteed contiguous byte literals (`len >= 3`) from byte PCREs
//!    and screens definite misses in one pass.
//! 3. Budgeted `regex::bytes::RegexSet` batch gate (pure-Rust equivalent of
//!    `cli_argon_pcre_vectorscan`): deduplicates identical `(pattern, flags)`
//!    pairs into an alias table and screens eligible non-atomized byte regexes
//!    within a strict memory budget, skipping native per-rule `LazyRegex`
//!    compilation and execution on definite misses.

use crate::logical::{LogicalSignature, Subsignature};
use daachorse::DoubleArrayAhoCorasick;
use regex::bytes::{RegexSet, RegexSetBuilder};
use std::collections::HashMap;

/// Maximum PCRE slots covered by [`ArgonPcreGate`] (matches
/// `CLI_ARGON_PCRE_VECTORSCAN_MAX_SLOTS` in `argon_pcre_vectorscan.h`).
pub const CLI_ARGON_PCRE_MAX_SLOTS: usize = 65536;

/// Maximum batch compile retries when pruning unsupported patterns (matches
/// `MAX_COMPILE_RETRIES` in `argon_pcre_vectorscan.c`).
const MAX_COMPILE_RETRIES: usize = 16;

/// Memory budget per `RegexSet` batch and across all batches so Peak RSS stays
/// tightly bounded on large databases.
const REGEX_SET_SIZE_LIMIT: usize = 4 * 1024 * 1024;
const REGEX_SET_DFA_LIMIT: usize = 4 * 1024 * 1024;
const TOTAL_REGEX_SET_BUDGET: usize = 12 * 1024 * 1024;
const MAX_REGEX_SET_BATCH: usize = 512;
const MAX_REGEX_SET_PATTERNS: usize = 2048;
/// Above this buffer size, multi-pattern `RegexSet` screening is skipped in
/// favor of per-rule `LazyRegex` (only when a specific rule's trigger hits).
const MAX_REGEX_SET_SUBJECT: usize = 64 * 1024;

#[inline]
fn is_ascii_alnum(b: u8) -> bool {
    b.is_ascii_alphanumeric()
}

#[inline]
fn set_bit(bitmap: &mut [u64; 4], b: u8) {
    bitmap[(b >> 6) as usize] |= 1u64 << (b & 63);
}

#[inline]
fn has_bit(bitmap: &[u64; 4], b: u8) -> bool {
    (bitmap[(b >> 6) as usize] >> (b & 63)) & 1 != 0
}

#[derive(Clone, Debug)]
enum ByteMatcher {
    Exact(u8),
    Caseless(u8), // stored lowercase ASCII
    DotAny,
    DotNoLf,
    Bitmap([u64; 4]),
}

impl ByteMatcher {
    #[inline(always)]
    fn matches(&self, b: u8) -> bool {
        match self {
            ByteMatcher::Exact(x) => b == *x,
            ByteMatcher::Caseless(x) => b.to_ascii_lowercase() == *x,
            ByteMatcher::DotAny => true,
            ByteMatcher::DotNoLf => b != b'\n',
            ByteMatcher::Bitmap(map) => has_bit(map, b),
        }
    }
}

/// Fixed-width ASCII byte regex compiled directly from ClamAV PCRE syntax,
/// ported from `portable_regex` + `cli_argon_compile_regex` in
/// `wmetcalf/clamav#1` (`libclamav/argon_matcher.c`).
#[derive(Clone, Debug)]
pub struct PortableByteRegex {
    tokens: Box<[ByteMatcher]>,
    anchor_pos: usize,
    anchor_literal: Option<Box<[u8]>>,
    anchor_caseless: bool,
}

impl PortableByteRegex {
    /// Attempt to compile a PCRE pattern (already slash-unescaped, without
    /// inline flag prefix) if it falls within the `portable_regex` grammar and
    /// uses only `i` / `s` flags (`flags_bits`: bit 0 = caseless, bit 1 = dotall,
    /// bit 2 = any unsupported flag).
    pub fn try_compile(
        pattern: &str,
        caseless: bool,
        dotall: bool,
        unsupported_flags: bool,
    ) -> Option<Self> {
        if unsupported_flags || pattern.is_empty() || pattern.len() > 256 || !pattern.is_ascii() {
            return None;
        }
        let bytes = pattern.as_bytes();
        let mut p = 0usize;
        let mut tokens: Vec<ByteMatcher> = Vec::new();
        while p < bytes.len() {
            let matcher = if bytes[p] == b'[' {
                p += 1;
                if p >= bytes.len() || !is_ascii_alnum(bytes[p]) {
                    return None;
                }
                let mut map = [0u64; 4];
                while p < bytes.len() && is_ascii_alnum(bytes[p]) {
                    let first = bytes[p];
                    p += 1;
                    if p < bytes.len() && bytes[p] == b'-' {
                        p += 1;
                        if p >= bytes.len() || !is_ascii_alnum(bytes[p]) || first > bytes[p] {
                            return None;
                        }
                        let end = bytes[p];
                        let same_class = if first <= b'9' {
                            end <= b'9'
                        } else if first <= b'Z' {
                            end <= b'Z'
                        } else {
                            end <= b'z'
                        };
                        if !same_class {
                            return None;
                        }
                        p += 1;
                        for ch in first..=end {
                            if caseless && ch.is_ascii_alphabetic() {
                                set_bit(&mut map, ch.to_ascii_lowercase());
                                set_bit(&mut map, ch.to_ascii_uppercase());
                            } else {
                                set_bit(&mut map, ch);
                            }
                        }
                    } else if caseless && first.is_ascii_alphabetic() {
                        set_bit(&mut map, first.to_ascii_lowercase());
                        set_bit(&mut map, first.to_ascii_uppercase());
                    } else {
                        set_bit(&mut map, first);
                    }
                }
                if p >= bytes.len() || bytes[p] != b']' {
                    return None;
                }
                p += 1;
                ByteMatcher::Bitmap(map)
            } else if bytes[p] == b'\\' {
                p += 1;
                if p >= bytes.len() || !b".[](){}*+?|^$\\-#/".contains(&bytes[p]) {
                    return None;
                }
                let ch = bytes[p];
                p += 1;
                if caseless && ch.is_ascii_alphabetic() {
                    ByteMatcher::Caseless(ch.to_ascii_lowercase())
                } else {
                    ByteMatcher::Exact(ch)
                }
            } else {
                let ch = bytes[p];
                if !is_ascii_alnum(ch) && !b"_- =:./".contains(&ch) {
                    return None;
                }
                p += 1;
                if ch == b'.' {
                    if dotall {
                        ByteMatcher::DotAny
                    } else {
                        ByteMatcher::DotNoLf
                    }
                } else if caseless && ch.is_ascii_alphabetic() {
                    ByteMatcher::Caseless(ch.to_ascii_lowercase())
                } else {
                    ByteMatcher::Exact(ch)
                }
            };

            let mut repeat = 1usize;
            if p < bytes.len() && bytes[p] == b'{' {
                p += 1;
                if p >= bytes.len() || bytes[p] < b'1' || bytes[p] > b'9' {
                    return None;
                }
                repeat = 0;
                while p < bytes.len() && bytes[p].is_ascii_digit() {
                    repeat = repeat * 10 + (bytes[p] - b'0') as usize;
                    if repeat > 64 {
                        return None;
                    }
                    p += 1;
                }
                if p >= bytes.len() || bytes[p] != b'}' {
                    return None;
                }
                p += 1;
            }

            if tokens.len() + repeat > 64 {
                return None;
            }
            for _ in 0..repeat {
                tokens.push(matcher.clone());
            }
        }

        if tokens.is_empty() {
            return None;
        }

        // Select the longest exact literal run (or caseless literal run) to
        // anchor SIMD `memmem` / `memchr2` searches.
        let mut best_exact: Option<(usize, usize)> = None;
        let mut run_start = 0usize;
        let mut run_len = 0usize;
        for (idx, tok) in tokens.iter().enumerate() {
            if matches!(tok, ByteMatcher::Exact(_)) {
                if run_len == 0 {
                    run_start = idx;
                }
                run_len += 1;
                if best_exact.is_none_or(|(_, bl)| run_len > bl) {
                    best_exact = Some((run_start, run_len));
                }
            } else {
                run_len = 0;
            }
        }

        let (anchor_pos, anchor_literal, anchor_caseless) = if let Some((pos, len)) = best_exact {
            let lit: Vec<u8> = tokens[pos..pos + len]
                .iter()
                .map(|t| match t {
                    ByteMatcher::Exact(b) => *b,
                    _ => unreachable!(),
                })
                .collect();
            (pos, Some(lit.into_boxed_slice()), false)
        } else {
            // Find first caseless alpha token if any, to anchor via memchr2
            let mut first_ci = None;
            for (idx, tok) in tokens.iter().enumerate() {
                if let ByteMatcher::Caseless(b) = tok {
                    first_ci = Some((idx, *b));
                    break;
                }
            }
            if let Some((pos, b)) = first_ci {
                (pos, Some(vec![b].into_boxed_slice()), true)
            } else {
                (0, None, false)
            }
        };

        Some(Self {
            tokens: tokens.into_boxed_slice(),
            anchor_pos,
            anchor_literal,
            anchor_caseless,
        })
    }

    #[inline]
    fn match_at(&self, data: &[u8], start: usize) -> bool {
        let w = self.tokens.len();
        let Some(end) = start.checked_add(w) else {
            return false;
        };
        if end > data.len() {
            return false;
        }
        let slice = &data[start..end];
        for (tok, &b) in self.tokens.iter().zip(slice.iter()) {
            if !tok.matches(b) {
                return false;
            }
        }
        true
    }

    pub fn find_at(&self, data: &[u8], from: usize) -> Option<(usize, usize)> {
        let w = self.tokens.len();
        if from + w > data.len() {
            return None;
        }
        if let Some(lit) = self.anchor_literal.as_deref() {
            let apos = self.anchor_pos;
            let mut search = from + apos;
            let end_limit = data.len() - (w - apos - lit.len());
            if !self.anchor_caseless {
                if lit.len() == 1 {
                    let b = lit[0];
                    while search < end_limit {
                        let off = memchr::memchr(b, &data[search..end_limit])?;
                        let start = search + off - apos;
                        if self.match_at(data, start) {
                            return Some((start, start + w));
                        }
                        search = search + off + 1;
                    }
                } else {
                    let finder = memchr::memmem::Finder::new(lit);
                    while search + lit.len() <= end_limit {
                        let rel = finder.find(&data[search..end_limit])?;
                        let start = search + rel - apos;
                        if self.match_at(data, start) {
                            return Some((start, start + w));
                        }
                        search = search + rel + 1;
                    }
                }
                return None;
            } else {
                let lo = lit[0];
                let hi = lo.to_ascii_uppercase();
                while search < end_limit {
                    let off = memchr::memchr2(lo, hi, &data[search..end_limit])?;
                    let start = search + off - apos;
                    if self.match_at(data, start) {
                        return Some((start, start + w));
                    }
                    search = search + off + 1;
                }
                return None;
            }
        }

        let last = data.len() - w;
        for start in from..=last {
            if self.match_at(data, start) {
                return Some((start, start + w));
            }
        }
        None
    }

    pub fn is_match(&self, data: &[u8]) -> bool {
        self.find_at(data, 0).is_some()
    }

    pub fn count_matches(&self, data: &[u8], limit: usize) -> usize {
        if limit == 0 {
            return 0;
        }
        let mut count = 0usize;
        let mut pos = 0usize;
        while count < limit {
            let Some((_, end)) = self.find_at(data, pos) else {
                break;
            };
            count += 1;
            pos = end.max(pos + 1);
        }
        count
    }
}

/// Conservative required-literal extractor for byte-mode PCRE patterns, used by
/// the PCRE atom gate (ported from `argon_matrix_pcre_atom_gate_compile` in
/// `wmetcalf/clamav#1`).
///
/// Soundness: only returns `(bytes, caseless)` when `bytes` (length >= 3) MUST
/// appear contiguously in every match of the pattern.
pub fn extract_pcre_required_literal(pattern: &str, caseless: bool) -> Option<(Vec<u8>, bool)> {
    if pattern.is_empty() {
        return None;
    }
    let bytes = pattern.as_bytes();
    let mut best_exact: Option<Vec<u8>> = None;
    let mut best_nocase: Option<Vec<u8>> = None;
    let mut cur: Vec<u8> = Vec::new();
    let mut cur_caseless = caseless;

    let flush = |cur: &mut Vec<u8>,
                 cur_ci: bool,
                 best_exact: &mut Option<Vec<u8>>,
                 best_nocase: &mut Option<Vec<u8>>| {
        if cur.len() >= 3 {
            let target = if cur_ci { best_nocase } else { best_exact };
            if target.as_ref().is_none_or(|b| cur.len() > b.len()) {
                *target = Some(cur.clone());
            }
        }
        cur.clear();
    };

    let mut p = 0usize;
    let mut paren_depth = 0usize;
    while p < bytes.len() {
        let ch = bytes[p];
        // Handle inline flag prefixes only at start before any alternation/groups.
        if p == 0 && bytes.starts_with(b"(?") {
            if let Some(close) = bytes[2..].iter().position(|&b| b == b')') {
                let flags = &bytes[2..2 + close];
                if flags
                    .iter()
                    .all(|b| matches!(b, b'i' | b's' | b'm' | b'x' | b'U'))
                {
                    if flags.contains(&b'x') {
                        return None;
                    }
                    if flags.contains(&b'i') {
                        cur_caseless = true;
                    }
                    p += 3 + close;
                    continue;
                }
            }
        }

        // Top-level alternation means no single branch's literal is guaranteed.
        if ch == b'|' && paren_depth == 0 {
            return None;
        }

        let token_byte: Option<u8> = match ch {
            b'(' => {
                paren_depth += 1;
                flush(&mut cur, cur_caseless, &mut best_exact, &mut best_nocase);
                // Mid-pattern scoped/mode modifiers like `(?i)` / `(?-i)` or
                // lookarounds can alter matching semantics; bail conservatively
                // unless it's a plain non-capturing `(?:...)` or regular group.
                if bytes[p..].starts_with(b"(?") && !bytes[p..].starts_with(b"(?:") {
                    return None;
                }
                let mut depth = 1usize;
                p += 1;
                while p < bytes.len() && depth > 0 {
                    if bytes[p] == b'\\' && p + 1 < bytes.len() {
                        p += 2;
                        continue;
                    }
                    if bytes[p] == b'[' {
                        p += 1;
                        while p < bytes.len() && bytes[p] != b']' {
                            if bytes[p] == b'\\' && p + 1 < bytes.len() {
                                p += 2;
                            } else {
                                p += 1;
                            }
                        }
                    } else if bytes[p] == b'(' {
                        depth += 1;
                    } else if bytes[p] == b')' {
                        depth -= 1;
                    }
                    p += 1;
                }
                paren_depth -= 1;
                // Skip optional quantifier following `(...)` cleanly so `{m,n}`
                // digits are never misread as literal characters.
                if p < bytes.len() && matches!(bytes[p], b'?' | b'*' | b'+' | b'{') {
                    if bytes[p] == b'{' {
                        if let Some(close) = bytes[p..].iter().position(|&b| b == b'}') {
                            p += close + 1;
                        } else {
                            p += 1;
                        }
                    } else {
                        p += 1;
                    }
                    if p < bytes.len() && matches!(bytes[p], b'?' | b'+') {
                        p += 1;
                    }
                }
                continue;
            }
            b')' => return None, // unbalanced
            b'[' => {
                flush(&mut cur, cur_caseless, &mut best_exact, &mut best_nocase);
                p += 1;
                if p < bytes.len() && bytes[p] == b'^' {
                    p += 1;
                }
                if p < bytes.len() && bytes[p] == b']' {
                    p += 1;
                }
                while p < bytes.len() && bytes[p] != b']' {
                    if bytes[p] == b'\\' && p + 1 < bytes.len() {
                        p += 2;
                    } else {
                        p += 1;
                    }
                }
                if p >= bytes.len() {
                    return None;
                }
                p += 1;
                None
            }
            b'\\' => {
                p += 1;
                if p >= bytes.len() {
                    return None;
                }
                let esc = bytes[p];
                p += 1;
                match esc {
                    b'x' => {
                        if p < bytes.len() && bytes[p] == b'{' {
                            if let Some(close) = bytes[p..].iter().position(|&b| b == b'}') {
                                p += close + 1;
                            }
                            flush(&mut cur, cur_caseless, &mut best_exact, &mut best_nocase);
                            None
                        } else if p + 1 < bytes.len()
                            && bytes[p].is_ascii_hexdigit()
                            && bytes[p + 1].is_ascii_hexdigit()
                        {
                            let val =
                                u8::from_str_radix(std::str::from_utf8(&bytes[p..p + 2]).ok()?, 16)
                                    .ok()?;
                            p += 2;
                            Some(val)
                        } else {
                            flush(&mut cur, cur_caseless, &mut best_exact, &mut best_nocase);
                            None
                        }
                    }
                    b'n' => Some(b'\n'),
                    b'r' => Some(b'\r'),
                    b't' => Some(b'\t'),
                    // Character class escapes, boundaries, backreferences -> break run
                    b'd'
                    | b'D'
                    | b'w'
                    | b'W'
                    | b's'
                    | b'S'
                    | b'b'
                    | b'B'
                    | b'A'
                    | b'Z'
                    | b'z'
                    | b'G'
                    | b'K'
                    | b'R'
                    | b'X'
                    | b'C'
                    | b'p'
                    | b'P'
                    | b'0'..=b'9' => {
                        flush(&mut cur, cur_caseless, &mut best_exact, &mut best_nocase);
                        None
                    }
                    other if other.is_ascii_punctuation() => Some(other),
                    _ => {
                        flush(&mut cur, cur_caseless, &mut best_exact, &mut best_nocase);
                        None
                    }
                }
            }
            b'.' | b'^' | b'$' => {
                p += 1;
                flush(&mut cur, cur_caseless, &mut best_exact, &mut best_nocase);
                None
            }
            b'*' | b'+' | b'?' | b'{' => {
                // Unexpected quantifier without preceding literal
                p += 1;
                flush(&mut cur, cur_caseless, &mut best_exact, &mut best_nocase);
                None
            }
            other => {
                p += 1;
                Some(other)
            }
        };

        // Check if a quantifier immediately follows this token!
        let quantified = p < bytes.len() && matches!(bytes[p], b'?' | b'*' | b'+' | b'{');
        if quantified {
            // Skip quantifier body `{...}` or single char `?/*/+` plus lazy `?` / possessive `+`
            if bytes[p] == b'{' {
                if let Some(close) = bytes[p..].iter().position(|&b| b == b'}') {
                    p += close + 1;
                } else {
                    p += 1;
                }
            } else {
                p += 1;
            }
            if p < bytes.len() && matches!(bytes[p], b'?' | b'+') {
                p += 1;
            }
            // Any quantifier breaks the contiguous literal run safely.
            flush(&mut cur, cur_caseless, &mut best_exact, &mut best_nocase);
            continue;
        }

        if let Some(b) = token_byte {
            // If case-insensitive, normalize ASCII letters to lowercase for the
            // nocase automaton; non-letters match identically either way.
            let push_b = if cur_caseless {
                b.to_ascii_lowercase()
            } else {
                b
            };
            cur.push(push_b);
        }
    }
    flush(&mut cur, cur_caseless, &mut best_exact, &mut best_nocase);

    if let Some(exact) = best_exact {
        return Some((exact, false));
    }
    best_nocase.map(|b| (b, true))
}

#[derive(Clone, Copy, Debug)]
struct PcreAlias {
    slot: u32,
    representative: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SlotGate {
    Uncovered,
    AtomGate,
    RegexSet,
}

fn has_wide_quantifier(src: &str) -> bool {
    let b = src.as_bytes();
    let mut i = 0usize;
    while i < b.len() {
        if b[i] == b'\\' {
            i += 2;
            continue;
        }
        if b[i] == b'{' {
            i += 1;
            let mut val = 0usize;
            let mut any_digit = false;
            while i < b.len() && b[i].is_ascii_digit() {
                any_digit = true;
                val = val
                    .saturating_mul(10)
                    .saturating_add((b[i] - b'0') as usize);
                if val > 64 {
                    return true;
                }
                i += 1;
            }
            if any_digit && i < b.len() && b[i] == b',' {
                i += 1;
                let mut hi = 0usize;
                while i < b.len() && b[i].is_ascii_digit() {
                    hi = hi.saturating_mul(10).saturating_add((b[i] - b'0') as usize);
                    if hi > 64 {
                        return true;
                    }
                    i += 1;
                }
            }
            continue;
        }
        i += 1;
    }
    false
}

#[derive(Debug)]
struct RegexSetBatch {
    set: RegexSet,
    slot_ids: Box<[u32]>,
}

/// Statistics for `ArgonPcreGate` reported via `HDC_MEM_STATS=1` or benchmarks.
#[derive(Clone, Copy, Debug, Default)]
pub struct ArgonPcreStats {
    pub total_pcres: usize,
    pub portable_count: usize,
    pub atom_gate_covered: usize,
    pub regex_set_covered: usize,
    pub regex_set_batches: usize,
    pub aliases_deduped: usize,
    pub approx_bytes: usize,
}

/// Pure-Rust multi-regex miss gate for logical PCRE subsignatures, ported from
/// `cli_argon_pcre_vectorscan` + `build_pcre_atom_gate` in `wmetcalf/clamav#1`.
pub struct ArgonPcreGate {
    /// Map `(sig_index, subsig_index)` -> `pcre_slot_id`.
    slot_map: HashMap<(u32, u32), u32>,
    pub slot_count: usize,
    slot_gates: Box<[SlotGate]>,
    exact_atoms: Option<DoubleArrayAhoCorasick<u32>>,
    exact_atom_slots: Vec<Box<[u32]>>,
    nocase_atoms: Option<DoubleArrayAhoCorasick<u32>>,
    nocase_atom_slots: Vec<Box<[u32]>>,
    batches: Vec<RegexSetBatch>,
    aliases: Vec<PcreAlias>,
    pub stats: ArgonPcreStats,
}

impl std::fmt::Debug for ArgonPcreGate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ArgonPcreGate")
            .field("slot_count", &self.slot_count)
            .field("stats", &self.stats)
            .finish()
    }
}

impl ArgonPcreGate {
    pub fn build(logical: &[LogicalSignature]) -> Option<Self> {
        let mut slot_map: HashMap<(u32, u32), u32> = HashMap::new();
        let mut sources: Vec<(&str, bool)> = Vec::new();
        let mut portable_flags: Vec<bool> = Vec::new();
        let mut portable_count = 0usize;

        for (si, sig) in logical.iter().enumerate() {
            for (ssi, sub) in sig.subsignatures.iter().enumerate() {
                let Subsignature::Pcre(pcre) = sub else {
                    continue;
                };
                if sources.len() >= CLI_ARGON_PCRE_MAX_SLOTS {
                    break;
                }
                let slot_id = sources.len() as u32;
                slot_map.insert((si as u32, ssi as u32), slot_id);
                let is_port = pcre.regex.portable().is_some();
                if is_port {
                    portable_count += 1;
                }
                portable_flags.push(is_port);
                sources.push((pcre.regex.source(), pcre.regex.is_caseless()));
            }
        }

        let slot_count = sources.len();
        if slot_count == 0 {
            return None;
        }

        // Deduplicate identical PCRE expressions across slots (`regex_alias` in PR #1).
        let mut seen_expr: HashMap<&str, u32> = HashMap::with_capacity(slot_count);
        let mut aliases: Vec<PcreAlias> = Vec::new();
        let mut is_rep = vec![false; slot_count];
        for (slot, &(src, _)) in sources.iter().enumerate() {
            if let Some(&rep) = seen_expr.get(src) {
                aliases.push(PcreAlias {
                    slot: slot as u32,
                    representative: rep,
                });
            } else {
                seen_expr.insert(src, slot as u32);
                is_rep[slot] = true;
            }
        }

        let mut slot_gates = vec![SlotGate::Uncovered; slot_count].into_boxed_slice();
        let mut exact_map: HashMap<Vec<u8>, Vec<u32>> = HashMap::new();
        let mut nocase_map: HashMap<Vec<u8>, Vec<u32>> = HashMap::new();
        let mut unatomized_reps: Vec<(u32, &str)> = Vec::new();
        let mut atom_covered_reps = 0usize;

        for (slot, &(src, caseless)) in sources.iter().enumerate() {
            if !is_rep[slot] || portable_flags[slot] {
                continue;
            }
            if let Some((lit, ci)) = extract_pcre_required_literal(src, caseless) {
                slot_gates[slot] = SlotGate::AtomGate;
                atom_covered_reps += 1;
                if ci {
                    nocase_map.entry(lit).or_default().push(slot as u32);
                } else {
                    exact_map.entry(lit).or_default().push(slot as u32);
                }
            } else if !has_wide_quantifier(src) {
                unatomized_reps.push((slot as u32, src));
            }
        }

        let (exact_atoms, exact_atom_slots, exact_bytes) = build_atom_daachorse(exact_map);
        let (nocase_atoms, nocase_atom_slots, nocase_bytes) = build_atom_daachorse(nocase_map);

        // Compile budgeted `RegexSet` batches for eligible non-atomized PCREs
        // (width-guarded and retry-pruned like `cli_argon_pcre_vectorscan`).
        let mut batches: Vec<RegexSetBatch> = Vec::new();
        let mut regex_set_covered_reps = 0usize;
        let mut set_budget_used = 0usize;
        let capped_reps = &unatomized_reps[..unatomized_reps.len().min(MAX_REGEX_SET_PATTERNS)];
        for chunk in capped_reps.chunks(MAX_REGEX_SET_BATCH) {
            if set_budget_used >= TOTAL_REGEX_SET_BUDGET {
                break;
            }
            if let Some((batch, approx)) = compile_regex_set_batch(chunk) {
                regex_set_covered_reps += batch.slot_ids.len();
                for &sid in batch.slot_ids.iter() {
                    slot_gates[sid as usize] = SlotGate::RegexSet;
                }
                set_budget_used += approx;
                batches.push(batch);
            }
        }

        // Propagate coverage flags to aliases
        for alias in &aliases {
            if portable_flags[alias.representative as usize] {
                continue;
            }
            slot_gates[alias.slot as usize] = slot_gates[alias.representative as usize];
        }
        let atom_gate_covered = slot_gates
            .iter()
            .filter(|&&g| g == SlotGate::AtomGate)
            .count();
        let regex_set_covered = slot_gates
            .iter()
            .filter(|&&g| g == SlotGate::RegexSet)
            .count();
        let _ = (atom_covered_reps, regex_set_covered_reps);

        let approx_bytes = exact_bytes
            + nocase_bytes
            + set_budget_used
            + slot_gates.len()
            + aliases.len() * std::mem::size_of::<PcreAlias>();

        let regex_set_batches = batches.len();
        let aliases_deduped = aliases.len();
        Some(Self {
            slot_map,
            slot_count,
            slot_gates,
            exact_atoms,
            exact_atom_slots,
            nocase_atoms,
            nocase_atom_slots,
            batches,
            aliases,
            stats: ArgonPcreStats {
                total_pcres: slot_count,
                portable_count,
                atom_gate_covered,
                regex_set_covered,
                regex_set_batches,
                aliases_deduped,
                approx_bytes,
            },
        })
    }

    #[inline]
    pub fn slot_of(&self, sig_index: u32, subsig_index: u32) -> Option<u32> {
        self.slot_map.get(&(sig_index, subsig_index)).copied()
    }

    #[inline]
    pub fn slot_gate(&self, slot_id: u32) -> SlotGate {
        self.slot_gates
            .get(slot_id as usize)
            .copied()
            .unwrap_or(SlotGate::Uncovered)
    }

    /// Screen only `AtomGate`-covered slots (`daachorse` required-literal pass).
    pub fn screen_atom_gate(&self, subject: &[u8]) -> Vec<u8> {
        let mut slots = vec![1u8; self.slot_count];
        for (i, &g) in self.slot_gates.iter().enumerate() {
            if g == SlotGate::AtomGate {
                slots[i] = 0;
            }
        }

        if let Some(ref pma) = self.exact_atoms {
            for m in pma.find_overlapping_iter(subject) {
                let vi = m.value() as usize;
                for &sid in self.exact_atom_slots[vi].iter() {
                    slots[sid as usize] = 1;
                }
            }
        }

        if let Some(ref pma) = self.nocase_atoms {
            thread_local! {
                static PCRE_LOWERED: std::cell::RefCell<Vec<u8>> = const { std::cell::RefCell::new(Vec::new()) };
            }
            PCRE_LOWERED.with(|cell| {
                let mut lowered = cell.borrow_mut();
                if lowered.len() < subject.len() {
                    lowered.resize(subject.len(), 0);
                }
                for (dst, &src) in lowered[..subject.len()].iter_mut().zip(subject.iter()) {
                    *dst = src.to_ascii_lowercase();
                }
                for m in pma.find_overlapping_iter(&lowered[..subject.len()]) {
                    let vi = m.value() as usize;
                    for &sid in self.nocase_atom_slots[vi].iter() {
                        slots[sid as usize] = 1;
                    }
                }
            });
        }

        for alias in &self.aliases {
            if self.slot_gates[alias.slot as usize] == SlotGate::AtomGate {
                slots[alias.slot as usize] = slots[alias.representative as usize];
            }
        }
        slots
    }

    /// Screen only `RegexSet`-covered slots (bounded `RegexSet` pass for
    /// subjects `<= MAX_REGEX_SET_SUBJECT`).
    pub fn screen_regex_set(&self, subject: &[u8]) -> Vec<u8> {
        let mut slots = vec![1u8; self.slot_count];
        if subject.len() > MAX_REGEX_SET_SUBJECT || self.batches.is_empty() {
            return slots;
        }
        for (i, &g) in self.slot_gates.iter().enumerate() {
            if g == SlotGate::RegexSet {
                slots[i] = 0;
            }
        }
        for batch in &self.batches {
            for idx in batch.set.matches(subject).iter() {
                let sid = batch.slot_ids[idx];
                slots[sid as usize] = 1;
            }
        }
        for alias in &self.aliases {
            if self.slot_gates[alias.slot as usize] == SlotGate::RegexSet {
                slots[alias.slot as usize] = slots[alias.representative as usize];
            }
        }
        slots
    }
}

fn build_atom_daachorse(
    map: HashMap<Vec<u8>, Vec<u32>>,
) -> (Option<DoubleArrayAhoCorasick<u32>>, Vec<Box<[u32]>>, usize) {
    if map.is_empty() {
        return (None, Vec::new(), 0);
    }
    let mut patvals = Vec::with_capacity(map.len());
    let mut atom_slots = Vec::with_capacity(map.len());
    let mut approx_bytes = 0usize;
    for (i, (bytes, slots)) in map.into_iter().enumerate() {
        approx_bytes += bytes.len() + slots.len() * 4;
        patvals.push((bytes, i as u32));
        atom_slots.push(slots.into_boxed_slice());
    }
    match DoubleArrayAhoCorasick::<u32>::with_values(patvals) {
        Ok(pma) => {
            approx_bytes += pma.heap_bytes();
            (Some(pma), atom_slots, approx_bytes)
        }
        Err(_) => (None, Vec::new(), 0),
    }
}

fn compile_regex_set_batch(entries: &[(u32, &str)]) -> Option<(RegexSetBatch, usize)> {
    // Filter out expressions that fail single-regex byte compilation (e.g.
    // backreferences/lookarounds) so one unsupported pattern doesn't force the
    // whole batch to drop valid patterns.
    let mut active: Vec<(u32, &str)> = if entries.len() <= 256 {
        entries
            .iter()
            .copied()
            .filter(|(_, s)| {
                regex::bytes::RegexBuilder::new(s)
                    .unicode(false)
                    .size_limit(REGEX_SET_SIZE_LIMIT)
                    .build()
                    .is_ok()
            })
            .collect()
    } else {
        entries.to_vec()
    };
    let mut retries = 0usize;
    while !active.is_empty() {
        let mut builder = RegexSetBuilder::new(active.iter().map(|(_, s)| *s));
        builder
            .unicode(false)
            .size_limit(REGEX_SET_SIZE_LIMIT)
            .dfa_size_limit(REGEX_SET_DFA_LIMIT);
        match builder.build() {
            Ok(set) => {
                let slot_ids: Box<[u32]> = active.iter().map(|(id, _)| *id).collect();
                let est = slot_ids.len() * 2048;
                return Some((RegexSetBatch { set, slot_ids }, est));
            }
            Err(_) => {
                if retries >= MAX_COMPILE_RETRIES || active.len() <= 1 {
                    return None;
                }
                retries += 1;
                let keep = active.len() / 2;
                active.truncate(keep);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use regex::bytes::RegexBuilder;

    #[test]
    fn portable_regex_matches_rust_regex_semantics() {
        let cases = [
            (r"Abc[0-9]{2}_[a-z]{3}", false, false),
            (r"http://test\.com/[a-z0-9]{4}", true, false),
            (r"a.b.c", false, false),
            (r"a.b.c", false, true),
            (r"[A-Za-z]{4}:[0-9]{2}", false, false),
        ];
        let hay = b"xxAbc42_xyz yy http://TEST.com/ab12 zz a\nb\nc aXbYc ABCD:99 Abc42_xyz";
        for (pat, ci, dotall) in cases {
            let port = PortableByteRegex::try_compile(pat, ci, dotall, false)
                .expect("expected portable regex");
            let flags = match (ci, dotall) {
                (true, true) => "(?is)",
                (true, false) => "(?i)",
                (false, true) => "(?s)",
                (false, false) => "",
            };
            let re = RegexBuilder::new(&format!("{flags}{pat}"))
                .unicode(false)
                .build()
                .unwrap();
            assert_eq!(port.is_match(hay), re.is_match(hay), "pat={pat}");
            assert_eq!(
                port.count_matches(hay, usize::MAX),
                re.find_iter(hay).count(),
                "count pat={pat}"
            );
            assert_eq!(
                port.find_at(hay, 0),
                re.find(hay).map(|m| (m.start(), m.end())),
                "find pat={pat}"
            );
        }
    }

    #[test]
    fn portable_regex_rejects_unsupported_constructs() {
        assert!(PortableByteRegex::try_compile("a|b", false, false, false).is_none());
        assert!(PortableByteRegex::try_compile("ab*c", false, false, false).is_none());
        assert!(PortableByteRegex::try_compile("abc", false, false, true).is_none());
        assert!(PortableByteRegex::try_compile("[z-a]", false, false, false).is_none());
        assert!(PortableByteRegex::try_compile("[9-a]", false, false, false).is_none());
        assert!(PortableByteRegex::try_compile("a{65}", false, false, false).is_none());
    }

    #[test]
    fn required_literal_extractor_is_sound() {
        assert_eq!(
            extract_pcre_required_literal(r"powershell.*-enc", false),
            Some((b"powershell".to_vec(), false))
        );
        assert_eq!(extract_pcre_required_literal(r"abc|def", false), None);
        assert_eq!(
            extract_pcre_required_literal(r"(?:eval)?alert", false),
            Some((b"alert".to_vec(), false))
        );
        assert_eq!(extract_pcre_required_literal(r"ab?cd", false), None);
        assert_eq!(
            extract_pcre_required_literal(r"\x4d\x5a\x90\x00", false),
            Some((vec![0x4d, 0x5a, 0x90, 0x00], false))
        );
    }
}
