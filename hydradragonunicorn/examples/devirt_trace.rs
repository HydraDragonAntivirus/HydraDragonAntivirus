//! Where does the sample's own protector end the devirtualized build? Run the
//! rebuilt PE through the loader-capture emulator and report the first
//! `ExitProcess` / `TerminateProcess` caller (`CaptureState::exit_caller`).
//!
//! `devirt_trace <rebuilt.exe>`

use hydradragonunicorn::unpacker::vmp_rebuild;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        eprintln!("Usage: {prog} <rebuilt.exe>", prog = args[0]);
        std::process::exit(1);
    }
    let data = std::fs::read(&args[1]).expect("read exe");
    let mut warnings = Vec::new();
    // rt candidates: unknown here — pass empty; the capture run still walks the loader.
    vmp_rebuild::debug_capture_run(&data, &mut warnings);
    for w in &warnings {
        eprintln!("[warn] {w}");
    }
    println!("capture run complete - see [selfprotect] lines above");
}
