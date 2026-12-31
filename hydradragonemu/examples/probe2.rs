//! Hook the sample's wide-string compare (0x14000A990) and print both operands.
//!
//! `probe2 <file.exe> <hook_addr>`

use hydradragonemu::emu::{GuestCpu, RegisterX86};
use hydradragonemu::unpacker::engine::{Sample, UnpackerEngine, entrypoint};

const TIMEOUT_US: u64 = 40_000_000;
const MAX_INSTRUCTIONS: usize = 40_000_000;

fn wstr(uc: &GuestCpu<'static, ()>, p: u64) -> String {
    let mut out = Vec::new();
    for i in 0..128u64 {
        let mut b = [0u8; 2];
        if uc.mem_read(p + i * 2, &mut b).is_err() {
            break;
        }
        let c = u16::from_le_bytes(b);
        if c == 0 {
            break;
        }
        out.push(c as u8);
    }
    String::from_utf8_lossy(&out).to_string()
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let data = std::fs::read(&args[1]).expect("read exe");
    let addr = u64::from_str_radix(args[2].trim_start_matches("0x"), 16).expect("addr");
    let sample = Sample::from_bytes(&data).expect("PE");
    let ep = entrypoint(&sample.opt_header);
    let mut eng = UnpackerEngine::new(sample, "memory").with_trace_mode(true);
    eng.init_uc().expect("init");
    eng.set_controls(false, false);
    eng.set_end_addr(u64::MAX);
    if let Some(uc) = eng.emu_mut() {
        uc.add_code_hook(addr, addr, move |uc, _a, _s| {
            let rcx = uc.reg_read(RegisterX86::RCX).unwrap_or(0);
            let rdx = uc.reg_read(RegisterX86::RDX).unwrap_or(0);
            println!("CMP {:#x}: {:?} vs {:?}", rcx, wstr(uc, rcx), wstr(uc, rdx));
        })
        .ok();
    }
    let _ = eng.emu_from(ep, TIMEOUT_US, MAX_INSTRUCTIONS);
    let _ = eng.continue_unpacking(TIMEOUT_US, MAX_INSTRUCTIONS);
    println!("end: {:?}", eng.end);
}
