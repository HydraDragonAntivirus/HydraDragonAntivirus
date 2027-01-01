//! Stage timings of `extract_pe_features_v2` over a file list, slowest first.
//!
//! `bench_features <files.lst>`

use openedr_static::memtrack;
use openedr_static::ml::pe_combined::{extract_pe_features_v2, forget_emulation};

fn main() {
    let list = std::env::args()
        .nth(1)
        .expect("usage: bench_features <files.lst>");
    let text = std::fs::read_to_string(&list).expect("file list");
    let mut agg: std::collections::HashMap<&'static str, (u64, u64, u64)> = Default::default();
    let mut total = std::time::Duration::ZERO;
    let mut n = 0usize;
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let Ok(data) = std::fs::read(line) else { continue };
        let t = std::time::Instant::now();
        let (_v, stages) = memtrack::time_scan(|| extract_pe_features_v2(&data));
        total += t.elapsed();
        n += 1;
        for s in &stages {
            let e = agg.entry(s.name).or_default();
            e.0 += s.calls;
            e.1 += s.self_ns;
            e.2 = e.2.max(s.max_ns);
        }
        forget_emulation();
    }
    println!("files={n} total_ms={}", total.as_millis());
    let mut v: Vec<_> = agg.into_iter().collect();
    v.sort_by_key(|(_, (_, ns, _))| std::cmp::Reverse(*ns));
    for (name, (calls, ns, max)) in v {
        println!(
            "{:>10.1} ms  calls={:>6}  max={:>9.1} ms  {}",
            ns as f64 / 1e6,
            calls,
            max as f64 / 1e6,
            name
        );
    }
}
