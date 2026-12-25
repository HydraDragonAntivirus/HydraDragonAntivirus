//! The same 13-instruction loop in native code, as the ceiling the emulators
//! are measured against.

use std::time::Instant;

fn main() {
    let iters: u64 = std::env::args()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(2_000_000);
    let mut acc = 0u64;
    let t0 = Instant::now();
    for _ in 0..iters {
        // 10 x nop ; add rax, 1 ; cmp rax, rcx ; jb back
        std::hint::black_box(());
        std::hint::black_box(());
        std::hint::black_box(());
        std::hint::black_box(());
        std::hint::black_box(());
        std::hint::black_box(());
        std::hint::black_box(());
        std::hint::black_box(());
        std::hint::black_box(());
        std::hint::black_box(());
        acc = acc.wrapping_add(1);
        if acc < iters {
            acc = std::hint::black_box(acc);
        }
    }
    let dt = t0.elapsed().as_secs_f64();
    let insns = iters * 13;
    println!(
        "native       insns={insns:<12} wall={dt:.3}s -> {:.2} M insn/s",
        insns as f64 / dt / 1e6
    );
    println!("acc={acc}");
}
