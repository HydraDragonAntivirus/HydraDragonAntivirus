// emulator/unicorn_backend.rs — CPU emulator backend on remu64 (pure Rust x86).
//
// Ported from the Unicorn (C) backend to `remu64`, keeping the `Emulator` trait
// contract used by the scanner. remu64 emulates x86-16/32/64 in pure Rust.

use super::{CodeHookFn, EmulObserver, EmulateOrigin, Emulator, HookHandle, HookType, MemHookFn};
use crate::error::{AvError, AvResult};
use crate::filetype::Pe32File;
use remu64::hooks::{HookAction, HookManager};
use remu64::memory::{MemoryTrait as _, OwnedMemory, Permission};
use remu64::{Engine, EngineMode, Register};
use std::collections::HashMap;
use unicorn_engine::RegisterX86;

const STACK_ADDR: u64 = 0x7F00_0000;
const STACK_SIZE: u64 = 0x0010_0000;
const PAGE_SIZE: u64 = 0x1000;
const TIMEOUT_US: u64 = 10 * 1_000_000;

fn page_align(n: u64) -> u64 {
    (n + PAGE_SIZE - 1) & !(PAGE_SIZE - 1)
}

fn map_perms(prot: u32) -> Permission {
    let mut p = Permission::NONE;
    if prot & 1 != 0 { p |= Permission::READ; }
    if prot & 2 != 0 { p |= Permission::WRITE; }
    if prot & 4 != 0 { p |= Permission::EXEC; }
    p
}

fn map_reg(reg: u32) -> Option<Register> {
    use unicorn_engine::RegisterX86 as R;
    let r = reg as i32;
    Some(match r {
        x if x == R::RAX as i32 => Register::RAX,
        x if x == R::RBX as i32 => Register::RBX,
        x if x == R::RCX as i32 => Register::RCX,
        x if x == R::RDX as i32 => Register::RDX,
        x if x == R::RSI as i32 => Register::RSI,
        x if x == R::RDI as i32 => Register::RDI,
        x if x == R::RBP as i32 => Register::RBP,
        x if x == R::RSP as i32 => Register::RSP,
        x if x == R::R8 as i32 => Register::R8,
        x if x == R::R9 as i32 => Register::R9,
        x if x == R::R10 as i32 => Register::R10,
        x if x == R::R11 as i32 => Register::R11,
        x if x == R::R12 as i32 => Register::R12,
        x if x == R::R13 as i32 => Register::R13,
        x if x == R::R14 as i32 => Register::R14,
        x if x == R::R15 as i32 => Register::R15,
        x if x == R::RIP as i32 => Register::RIP,
        x if x == R::RFLAGS as i32 => Register::RFLAGS,
        x if x == R::EAX as i32 => Register::EAX,
        x if x == R::EBX as i32 => Register::EBX,
        x if x == R::ECX as i32 => Register::ECX,
        x if x == R::EDX as i32 => Register::EDX,
        x if x == R::ESI as i32 => Register::ESI,
        x if x == R::EDI as i32 => Register::EDI,
        x if x == R::EBP as i32 => Register::EBP,
        x if x == R::ESP as i32 => Register::ESP,
        x if x == R::EIP as i32 => Register::RIP,
        x if x == R::EFLAGS as i32 => Register::RFLAGS,
        x if x == R::AX as i32 => Register::AX,
        x if x == R::BX as i32 => Register::BX,
        x if x == R::CX as i32 => Register::CX,
        x if x == R::DX as i32 => Register::DX,
        x if x == R::SI as i32 => Register::SI,
        x if x == R::DI as i32 => Register::DI,
        x if x == R::BP as i32 => Register::BP,
        x if x == R::SP as i32 => Register::SP,
        x if x == R::AL as i32 => Register::AL,
        x if x == R::BL as i32 => Register::BL,
        x if x == R::CL as i32 => Register::CL,
        x if x == R::DL as i32 => Register::DL,
        _ => return None,
    })
}

struct HookRunner<'a> {
    code_hooks: &'a mut Vec<(u64, CodeHookFn)>,
    mem_hooks: &'a mut Vec<(u64, HookType, MemHookFn)>,
}

impl HookManager<OwnedMemory> for HookRunner<'_> {
    fn on_code(&mut self, _engine: &mut Engine<OwnedMemory>, address: u64, size: usize) -> remu64::Result<HookAction> {
        for (_, hook) in self.code_hooks.iter_mut() {
            hook(address, size as u32);
        }
        Ok(HookAction::Continue)
    }

    fn on_mem_fault(&mut self, _engine: &mut Engine<OwnedMemory>, address: u64, size: usize) -> remu64::Result<bool> {
        let mut handled = false;
        for (_, _kind, hook) in self.mem_hooks.iter_mut() {
            if hook(address, size, 0) {
                handled = true;
            }
        }
        Ok(handled)
    }
}

pub struct UnicornEmulator {
    engine: Engine<OwnedMemory>,
    observers: Vec<(HookHandle, Box<dyn EmulObserver>)>,
    code_hooks: Vec<(u64, CodeHookFn)>,
    mem_hooks: Vec<(u64, HookType, MemHookFn)>,
    next_handle: u64,
    handles: HashMap<u64, bool>,
}

impl UnicornEmulator {
    pub fn new() -> AvResult<Self> {
        Ok(Self {
            engine: Engine::new(EngineMode::Mode32),
            observers: Vec::new(),
            code_hooks: Vec::new(),
            mem_hooks: Vec::new(),
            next_handle: 1,
            handles: HashMap::new(),
        })
    }

    fn alloc_handle(&mut self) -> HookHandle {
        let h = HookHandle(self.next_handle);
        self.next_handle += 1;
        h
    }

    fn map_region(&mut self, addr: u64, size: u64, perms: u32) -> AvResult<()> {
        let aligned = page_align(size.max(PAGE_SIZE));
        let base = addr & !(PAGE_SIZE - 1);
        let end = page_align(addr + aligned);
        let span = end - base;
        let _ = self.engine.memory.map(base, span as usize, map_perms(perms));
        Ok(())
    }

    fn setup_stack(&mut self, stack_addr: u64, stack_size: u64) -> AvResult<()> {
        self.map_region(stack_addr, stack_size, 7)?;
        let esp = stack_addr + stack_size / 2;
        self.engine.reg_write(Register::ESP, esp);
        self.engine.reg_write(Register::EBP, esp);
        Ok(())
    }

    fn notify_starting(&mut self) -> AvResult<()> {
        for (_, o) in self.observers.iter_mut() {
            o.on_emulator_starting()?;
        }
        Ok(())
    }

    fn notify_stopped(&mut self) -> AvResult<()> {
        for (_, o) in self.observers.iter_mut() {
            o.on_emulator_stopped()?;
        }
        Ok(())
    }
}

impl Default for UnicornEmulator {
    fn default() -> Self {
        Self::new().expect("failed to create remu64 x86-32 instance")
    }
}

impl Emulator for UnicornEmulator {
    fn read_register(&self, reg: u32) -> AvResult<u64> {
        let r = map_reg(reg).ok_or_else(|| AvError::EmulatorInternal {
            reason: format!("unsupported register {reg}"),
        })?;
        Ok(self.engine.reg_read(r))
    }

    fn write_register(&mut self, reg: u32, value: u64) -> AvResult<()> {
        let r = map_reg(reg).ok_or_else(|| AvError::EmulatorInternal {
            reason: format!("unsupported register {reg}"),
        })?;
        self.engine.reg_write(r, value);
        Ok(())
    }

    fn read_memory(&self, addr: u64, size: usize) -> AvResult<Vec<u8>> {
        let mut buf = vec![0u8; size];
        self.engine.memory.read(addr, &mut buf).map_err(|e| AvError::EmulatorInternal {
            reason: format!("mem_read @{addr:#x}: {e:?}"),
        })?;
        Ok(buf)
    }

    fn write_memory(&mut self, addr: u64, data: &[u8]) -> AvResult<()> {
        self.engine.memory.write(addr, data).map_err(|e| AvError::EmulatorInternal {
            reason: format!("mem_write @{addr:#x}: {e:?}"),
        })
    }

    fn stop(&mut self) -> AvResult<()> {
        Ok(())
    }

    fn emulate_code(
        &mut self,
        code: &[u8],
        mapped_addr: u64,
        _stack_size: u32,
        stack_reserve: u32,
        start_addr: u64,
        max_instructions: u64,
    ) -> AvResult<()> {
        let code_size = page_align(code.len() as u64);
        self.map_region(mapped_addr, code_size, 7)?;
        self.engine.memory.write(mapped_addr, code).map_err(|e| AvError::EmulatorInternal {
            reason: format!("write code: {e:?}"),
        })?;
        let eff_stack = if stack_reserve > 0 { stack_reserve as u64 } else { STACK_SIZE };
        self.setup_stack(STACK_ADDR, eff_stack)?;
        self.notify_starting()?;
        let end_addr = mapped_addr + code.len() as u64;
        let mut runner = HookRunner { code_hooks: &mut self.code_hooks, mem_hooks: &mut self.mem_hooks };
        let result = self.engine.emu_start_with_hooks(start_addr, end_addr, TIMEOUT_US, max_instructions as usize, &mut runner);
        self.notify_stopped()?;
        result.map_err(|e| AvError::EmulatorInternal { reason: format!("emu_start: {e:?}") })
    }

    fn emulate_pe32(
        &mut self,
        pe: &Pe32File,
        rva_offset: u32,
        origin: EmulateOrigin,
        max_instructions: u64,
    ) -> AvResult<()> {
        let image_base = pe.image_base() as u64;
        let raw = pe.raw_data();
        let image_size = page_align(raw.len() as u64);
        self.map_region(image_base, image_size, 7)?;
        self.engine.memory.write(image_base, raw).map_err(|e| AvError::EmulatorInternal {
            reason: format!("write PE: {e:?}"),
        })?;
        let start_addr = match origin {
            EmulateOrigin::FromImageBase => image_base + rva_offset as u64,
            EmulateOrigin::FromEntryPoint => pe.entry_point_va() as u64 + rva_offset as u64,
        };
        self.setup_stack(STACK_ADDR, STACK_SIZE)?;
        self.notify_starting()?;
        let end_addr = image_base + image_size;
        let mut runner = HookRunner { code_hooks: &mut self.code_hooks, mem_hooks: &mut self.mem_hooks };
        let result = self.engine.emu_start_with_hooks(start_addr, end_addr, TIMEOUT_US, max_instructions as usize, &mut runner);
        self.notify_stopped()?;
        result.map_err(|e| AvError::EmulatorInternal { reason: format!("emu_start PE: {e:?}") })
    }

    fn add_observer(&mut self, observer: Box<dyn EmulObserver>) -> AvResult<HookHandle> {
        let h = self.alloc_handle();
        self.observers.push((h, observer));
        Ok(h)
    }

    fn remove_observer(&mut self, handle: HookHandle) -> AvResult<()> {
        self.observers.retain(|(h, _)| *h != handle);
        Ok(())
    }

    fn add_code_hook(&mut self, hook: CodeHookFn) -> AvResult<HookHandle> {
        let handle = self.alloc_handle();
        self.code_hooks.push((handle.0, hook));
        self.handles.insert(handle.0, true);
        Ok(handle)
    }

    fn add_mem_hook(&mut self, hook_type: HookType, hook: MemHookFn) -> AvResult<HookHandle> {
        if matches!(hook_type, HookType::Code) {
            return Err(AvError::InvalidArgument);
        }
        let handle = self.alloc_handle();
        self.mem_hooks.push((handle.0, hook_type, hook));
        self.handles.insert(handle.0, false);
        Ok(handle)
    }

    fn remove_hook(&mut self, handle: HookHandle) -> AvResult<()> {
        match self.handles.remove(&handle.0) {
            Some(true) => self.code_hooks.retain(|(h, _)| *h != handle.0),
            Some(false) => self.mem_hooks.retain(|(h, _, _)| *h != handle.0),
            None => {}
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_emulator() {
        assert!(UnicornEmulator::new().is_ok());
    }

    #[test]
    fn read_write_register() {
        let mut emu = UnicornEmulator::new().unwrap();
        emu.map_region(0x1000, 0x1000, 7).unwrap();
        emu.write_register(RegisterX86::EAX as u32, 0xDEAD_BEEF).unwrap();
        assert_eq!(emu.read_register(RegisterX86::EAX as u32).unwrap(), 0xDEAD_BEEF);
    }

    #[test]
    fn read_write_memory() {
        let mut emu = UnicornEmulator::new().unwrap();
        emu.map_region(0x2000, 0x1000, 7).unwrap();
        emu.write_memory(0x2000, b"hello").unwrap();
        assert_eq!(emu.read_memory(0x2000, 5).unwrap(), b"hello");
    }
}
