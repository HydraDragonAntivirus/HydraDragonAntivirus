//! Run one PE through the unpacker engine (interpreter, so every instruction is
//! hooked) and print the last IPs before the emulation stops.
//!
//! `trace_tail <file.exe> [tail_len]`

use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;

use hydradragonemu::emu::RegisterX86;
use hydradragonemu::unpacker::engine::{Sample, UnpackerEngine, entrypoint};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        eprintln!("Usage: trace_tail <file.exe> [tail_len]");
        std::process::exit(1);
    }
    let tail_len: usize = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(80);
    let data = std::fs::read(&args[1]).expect("read exe");
    let sample = Sample::from_bytes(&data).expect("PE");
    let ep = entrypoint(&sample.opt_header);
    let mut eng = UnpackerEngine::new(sample, "memory").with_trace_mode(true);
    eng.init_uc().expect("init");
    eng.set_controls(false, false);
    eng.set_end_addr(u64::MAX);

    let stop_at: u64 = args
        .get(3)
        .and_then(|s| u64::from_str_radix(s.trim().trim_start_matches("0x"), 16).ok())
        .unwrap_or(0);
    let ring: Rc<RefCell<VecDeque<u64>>> = Rc::new(RefCell::new(VecDeque::with_capacity(tail_len)));
    let r2 = Rc::clone(&ring);
    if let Some(uc) = eng.emu_mut() {
        uc.add_code_hook(0, u64::MAX, move |uc, addr, _size| {
            if stop_at != 0 && addr == stop_at {
                uc.emu_stop().ok();
                return;
            }
            let mut g = r2.borrow_mut();
            if g.len() == g.capacity() {
                g.pop_front();
            }
            g.push_back(addr);
        })
        .ok();
    }
    let r = eng.emu_from(ep, 120_000_000, 200_000_000);
    println!("res={r:?} end={:?} ip={:?}", eng.end, eng.ip().map(|v| format!("{v:#x}")));
    let g = ring.borrow();
    let v: Vec<u64> = g.iter().copied().collect();
    for (i, a) in v.iter().enumerate() {
        println!("{i:4} {a:#x}");
    }
    if let Some(uc) = eng.emu_mut() {
        for (n, rg) in [
            ("rax", RegisterX86::RAX),
            ("rcx", RegisterX86::RCX),
            ("rdx", RegisterX86::RDX),
            ("rsp", RegisterX86::RSP),
            ("rbp", RegisterX86::RBP),
        ] {
            println!("  {n}={:#x}", uc.reg_read(rg as i32).unwrap_or(0));
        }
    }
}
