//! Parity and unit tests for the Argon & Boyer–Moore accelerations ported from:
//!   https://github.com/wmetcalf/clamav/pull/1 (`0476b6103`)

use hydradragonclamav::ac_guard::AC_GUARD_GROUP_MIN;
use hydradragonclamav::atomfilter_build::AtomFilterBuilder;
use hydradragonclamav::atomscan::AtomScratch;
use hydradragonclamav::bm_opt::{ExactSeedBitmap, radix_sort_u32, radix_sort_usize};
use hydradragonclamav::argon_pcre::{PortableByteRegex, extract_pcre_required_literal};
use hydradragonclamav::{Engine, MatcherOptions, ScanOptions};
use std::collections::HashMap;

fn hex_of(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn all_modes() -> [(&'static str, MatcherOptions, ScanOptions); 4] {
    [
        (
            "stock",
            MatcherOptions {
                argon_matcher: false,
                optimize_boyer_moore: false,
            },
            ScanOptions {
                argon_matcher: false,
                optimize_boyer_moore: false,
                ..ScanOptions::default()
            },
        ),
        (
            "argon",
            MatcherOptions {
                argon_matcher: true,
                optimize_boyer_moore: false,
            },
            ScanOptions {
                argon_matcher: true,
                optimize_boyer_moore: false,
                ..ScanOptions::default()
            },
        ),
        (
            "bm",
            MatcherOptions {
                argon_matcher: false,
                optimize_boyer_moore: true,
            },
            ScanOptions {
                argon_matcher: false,
                optimize_boyer_moore: true,
                ..ScanOptions::default()
            },
        ),
        (
            "argon+bm",
            MatcherOptions {
                argon_matcher: true,
                optimize_boyer_moore: true,
            },
            ScanOptions {
                argon_matcher: true,
                optimize_boyer_moore: true,
                ..ScanOptions::default()
            },
        ),
    ]
}

fn scan_signature_tuples(
    engine: &Engine,
    data: &[u8],
    opts: ScanOptions,
) -> Vec<(String, String)> {
    engine
        .scan_bytes(data, opts)
        .into_iter()
        .map(|m| (m.name, format!("{:?}", m.kind)))
        .collect()
}

#[test]
fn four_byte_ac_guard_groups_match_stock_across_all_modes_and_eof_bounds() {
    let mut ndb = String::new();
    let mut ldb = String::new();

    // Create 48 extended signatures sharing an 8-byte exact atom (`CommonPx`),
    // followed by 3 wildcard bytes and a distinct 4-byte guard key (`K000`..`K047`).
    for i in 0..(AC_GUARD_GROUP_MIN + 16) {
        let pfx = hex_of(b"CommonPx");
        let guard = hex_of(format!("K{i:03}").as_bytes());
        ndb.push_str(&format!("Guard.Ext.{i:03}:0:*:{pfx}??????{guard}\n"));
    }

    // Also add 40 logical signatures sharing a 16-byte exact atom (`LogPfx1234567890`,
    // matching MAX_ATOM=16) followed immediately (skip=0) by a 4-byte guard (`L000`..`L039`).
    for i in 0..(AC_GUARD_GROUP_MIN + 8) {
        let pfx = hex_of(b"LogPfx1234567890");
        let guard = hex_of(format!("L{i:03}").as_bytes());
        ldb.push_str(&format!("Guard.Log.{i:03};Target:0;0;{pfx}{guard}\n"));
    }

    // Plus an unguarded short signature sharing `CommonPx`
    ndb.push_str(&format!("Unguarded.Common:0:*:{}\n", hex_of(b"CommonPx")));

    let mut files = HashMap::new();
    files.insert("guard.ndb".to_string(), ndb.into_bytes());
    files.insert("guard.ldb".to_string(), ldb.into_bytes());

    let (argon_engine, _) = Engine::from_bytes_map_with_options(
        &files,
        MatcherOptions {
            argon_matcher: true,
            optimize_boyer_moore: true,
        },
    );
    let (guard_groups, guard_bytes) = argon_engine.guard_group_stats();
    assert!(
        guard_groups >= 2 && guard_bytes > 0,
        "expected >=2 AC guard groups to be built, got groups={guard_groups} bytes={guard_bytes}"
    );

    let payloads: Vec<Vec<u8>> = vec![
        b"clean buffer without any common prefix at all 123456".to_vec(),
        b"zz CommonPx___K017 zz LogPfx1234567890L005 zz".to_vec(),
        b"zz CommonPx___MISS zz LogPfx1234567890MISS zz".to_vec(),
        // Near-EOF boundary: guard bytes sit right at EOF / truncated fallback
        b"padding padding CommonPx___K047".to_vec(),
        b"padding padding CommonPx___K04".to_vec(),
        b"padding padding LogPfx1234567890L039".to_vec(),
    ];

    let engines: Vec<_> = all_modes()
        .into_iter()
        .map(|(name, m, s)| {
            let (e, _) = Engine::from_bytes_map_with_options(&files, m);
            (name, e, s)
        })
        .collect();

    for payload in &payloads {
        let baseline = scan_signature_tuples(&engines[0].1, payload, engines[0].2);
        for (name, engine, sopt) in &engines[1..] {
            let got = scan_signature_tuples(engine, payload, *sopt);
            assert_eq!(
                got,
                baseline,
                "mode {name} diverged on payload {:?}",
                String::from_utf8_lossy(payload)
            );
        }
    }
}

#[test]
fn pcre_portable_atom_gate_regex_set_and_alias_parity_across_modes() {
    let ldb = concat!(
        // Portable byte regex (no glob, case-insensitive)
        "Test.Pcre.Portable;Target:0;0&1;54524947;0/cmd[0-9]{2}_[a-z]{3}/i\n",
        // Portable byte regex with global count >= 2
        "Test.Pcre.PortGlob;Target:0;0&(1>1);54524947;0/hit_[a-z]{2}/g\n",
        // Non-portable PCRE covered by atom gate (required literal "powershell")
        "Test.Pcre.AtomGate;Target:0;0&1;54524947;0/powershell\\s+-enc\\s+[A-Za-z0-9+/=]{4,}/i\n",
        // Duplicate expression of AtomGate -> exercises alias dedup propagation
        "Test.Pcre.AtomAlias;Target:0;0&1;54524947;0/powershell\\s+-enc\\s+[A-Za-z0-9+/=]{4,}/i\n",
        // Unatomized PCRE with alternation -> covered by RegexSet batch gate
        "Test.Pcre.RegexSet;Target:0;0&1;54524947;0/(?:foo|bar)[0-9]{3}(?:baz|qux)/\n",
        // Unsupported by RegexSet/portable (backreference) -> stays inert on fallback
        "Test.Pcre.Backref;Target:0;0&1;54524947;0/(ab)\\1/\n",
    );

    let mut files = HashMap::new();
    files.insert("pcre.ldb".to_string(), ldb.as_bytes().to_vec());

    let (argon_engine, _) = Engine::from_bytes_map_with_options(
        &files,
        MatcherOptions {
            argon_matcher: true,
            optimize_boyer_moore: false,
        },
    );
    let stats = argon_engine
        .argon_pcre_stats()
        .expect("expected ArgonPcreGate stats");
    assert_eq!(stats.total_pcres, 6);
    assert_eq!(stats.portable_count, 2);
    assert!(stats.aliases_deduped >= 1);
    assert!(stats.atom_gate_covered >= 2);
    assert!(stats.regex_set_covered >= 1);

    let samples: Vec<&[u8]> = vec![
        b"no trigger here at all 0000000000000000",
        b"TRIG only trigger, all regexes miss completely",
        b"TRIG CMD42_xyz hit_aa hit_bb PowerShell  -enc  YWJjZA== bar123baz abab",
        b"TRIG hit_zz cmd99_abc foo777baz",
    ];

    let engines: Vec<_> = all_modes()
        .into_iter()
        .map(|(name, m, s)| {
            let (e, _) = Engine::from_bytes_map_with_options(&files, m);
            (name, e, s)
        })
        .collect();

    for sample in samples {
        let baseline = scan_signature_tuples(&engines[0].1, sample, engines[0].2);
        assert!(
            !baseline.is_empty() || sample.starts_with(b"no") || sample.contains(&b'm'),
        );
        for (name, engine, sopt) in &engines[1..] {
            let got = scan_signature_tuples(engine, sample, *sopt);
            assert_eq!(
                got,
                baseline,
                "PCRE parity mismatch in mode {name} for {:?}",
                String::from_utf8_lossy(sample)
            );
        }
    }
}

#[test]
fn portable_regex_and_literal_extractor_sanity() {
    let re = PortableByteRegex::try_compile(r"tag\.[a-z]{2}[0-9]{2}", false, false, false)
        .expect("should compile");
    assert!(re.is_match(b"xx tag.ab12 yy"));
    assert!(!re.is_match(b"xx tagXab12 yy"));
    assert_eq!(re.count_matches(b"tag.aa00 tag.bb11", 10), 2);

    assert_eq!(
        extract_pcre_required_literal(r"(?:a|b)marker_literal[0-9]+", false),
        Some((b"marker_literal".to_vec(), false))
    );
    assert_eq!(
        extract_pcre_required_literal(r"(?x)marker with spaces", false),
        None
    );
    assert_eq!(
        extract_pcre_required_literal(r"(foo){1,3}barbaz", false),
        Some((b"barbaz".to_vec(), false))
    );
}

#[test]
fn seed_bitmap_and_radix_sort_differential() {
    let mut files = HashMap::new();
    let ndb = format!(
        "S1:0:*:{}\nS2:0:*:{}\nS3:0:*:{}\n",
        hex_of(b"SeedAlphaOne"),
        hex_of(b"SeedBetaTwo"),
        hex_of(b"End3")
    );
    files.insert("seed.ndb".to_string(), ndb.into_bytes());
    let (db, _) = hydradragonclamav::Database::from_bytes_map(&files);
    let afdb_bm = AtomFilterBuilder::build_with_options(&db, true, true);
    let afdb_stock = AtomFilterBuilder::build_with_options(&db, false, false);

    assert!(afdb_bm.per_target[0].exact_seeds.is_some());
    assert!(afdb_stock.per_target[0].exact_seeds.is_none());

    let mut hay = vec![0x55u8; 2048];
    hay[0..12].copy_from_slice(b"SeedAlphaOne");
    hay[500..511].copy_from_slice(b"SeedBetaTwo");
    hay[2044..2048].copy_from_slice(b"End3");

    let mut scratch_bm = AtomScratch::new();
    let mut scratch_st = AtomScratch::new();
    let c_bm = scratch_bm.scan(&afdb_bm, &hay, 0);
    let c_st = scratch_st.scan(&afdb_stock, &hay, 0);
    for (idx, _) in afdb_bm.slots.iter().enumerate() {
        assert_eq!(c_bm.get(idx as u32), c_st.get(idx as u32));
    }

    // Direct ExactSeedBitmap coverage
    let seeds = ExactSeedBitmap::from_atoms([&b"XYZ"[..], &b"LongerAtom"[..]]).unwrap();
    let mut wins = Vec::new();
    let mut buf = vec![0u8; 300];
    buf[297..300].copy_from_slice(b"XYZ");
    seeds.for_each_active_window(&buf, |s, e| wins.push((s, e)));
    assert_eq!(wins, vec![(297, 300)]);

    // Radix sort edge cases
    let mut v32: Vec<u32> = (0u32..512).rev().collect();
    let mut v32_std = v32.clone();
    radix_sort_u32(&mut v32);
    v32_std.sort_unstable();
    assert_eq!(v32, v32_std);

    let mut vus: Vec<usize> = (0usize..300).rev().collect();
    let mut vus_std = vus.clone();
    radix_sort_usize(&mut vus);
    vus_std.sort_unstable();
    assert_eq!(vus, vus_std);
}

#[test]
fn cache_stamp_distinguishes_matcher_options() {
    let root = std::env::temp_dir().join(format!("hdav_opt_cache_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let db = root.join("db");
    std::fs::create_dir_all(&db).unwrap();
    std::fs::write(
        db.join("t.ndb"),
        format!("Test.Cache.Opt:0:*:{}\n", hex_of(b"HydraOptCacheTest")),
    )
    .unwrap();

    let (e_on, _) = Engine::from_database_dir_with_options(
        &db,
        MatcherOptions {
            argon_matcher: true,
            optimize_boyer_moore: true,
        },
    )
    .unwrap();
    let (e_off, _) = Engine::from_database_dir_with_options(
        &db,
        MatcherOptions {
            argon_matcher: false,
            optimize_boyer_moore: false,
        },
    )
    .unwrap();

    let data = b"prefix HydraOptCacheTest suffix";
    assert_eq!(
        scan_signature_tuples(&e_on, data, ScanOptions::default()),
        scan_signature_tuples(
            &e_off,
            data,
            ScanOptions {
                argon_matcher: false,
                optimize_boyer_moore: false,
                ..ScanOptions::default()
            }
        )
    );
    assert_eq!(e_off.seed_bitmap_stats().0, 0);
    assert_eq!(
        MatcherOptions::default(),
        MatcherOptions {
            argon_matcher: true,
            optimize_boyer_moore: false,
        }
    );
    let scan_def = ScanOptions::default();
    assert!(scan_def.argon_matcher);
    assert!(!scan_def.optimize_boyer_moore);
    let _ = std::fs::remove_dir_all(&root);
}
