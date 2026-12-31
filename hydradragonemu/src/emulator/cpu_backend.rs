// emulator/cpu_backend.rs — CPU emulator backend on the in-crate `emu` facade
// (the HydraDragonEmu-shaped layer over `hydradragonjit`).
//
// Ported from the legacy C backend to the `emu` facade, keeping the `Emulator` trait
// contract used by the scanner. The engine is the JIT back end in `src/emu`,
// which emulates x86-16/32/64.

use super::{CodeHookFn, EmulObserver, EmulateOrigin, Emulator, HookHandle, HookType, MemHookFn};
use crate::error::{AvError, AvResult};
use crate::filetype::Pe32File;
use crate::emu::uc_const::{Arch, HookType as UcHookType, Mode, Prot};
use crate::emu::{RegisterX86, UcHookId, GuestCpu};
use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;

const STACK_ADDR: u64 = 0x7F00_0000;
const STACK_SIZE: u64 = 0x0010_0000;
const PAGE_SIZE: u64 = 0x1000;
/// 30 s wall clock per emulation run: the per-file cap the unpacker uses too.
const TIMEOUT_US: u64 = 30 * 1_000_000;

fn page_align(n: u64) -> u64 {
    (n + PAGE_SIZE - 1) & !(PAGE_SIZE - 1)
}

fn map_prot(prot: u32) -> Prot {
    let mut p = 0;
    if prot & 1 != 0 { p |= Prot::READ.0; }
    if prot & 2 != 0 { p |= Prot::WRITE.0; }
    if prot & 4 != 0 { p |= Prot::EXEC.0; }
    Prot(p)
}

fn map_reg(reg: u32) -> Option<RegisterX86> {
    use crate::emu::RegisterX86 as R;
    let r = reg as i32;
    Some(match r {
        x if x == R::RAX as i32 => R::RAX,
        x if x == R::RBX as i32 => R::RBX,
        x if x == R::RCX as i32 => R::RCX,
        x if x == R::RDX as i32 => R::RDX,
        x if x == R::RSI as i32 => R::RSI,
        x if x == R::RDI as i32 => R::RDI,
        x if x == R::RBP as i32 => R::RBP,
        x if x == R::RSP as i32 => R::RSP,
        x if x == R::R8 as i32 => R::R8,
        x if x == R::R9 as i32 => R::R9,
        x if x == R::R10 as i32 => R::R10,
        x if x == R::R11 as i32 => R::R11,
        x if x == R::R12 as i32 => R::R12,
        x if x == R::R13 as i32 => R::R13,
        x if x == R::R14 as i32 => R::R14,
        x if x == R::R15 as i32 => R::R15,
        x if x == R::RIP as i32 => R::RIP,
        x if x == R::RFLAGS as i32 => R::RFLAGS,
        x if x == R::EAX as i32 => R::EAX,
        x if x == R::EBX as i32 => R::EBX,
        x if x == R::ECX as i32 => R::ECX,
        x if x == R::EDX as i32 => R::EDX,
        x if x == R::ESI as i32 => R::ESI,
        x if x == R::EDI as i32 => R::EDI,
        x if x == R::EBP as i32 => R::EBP,
        x if x == R::ESP as i32 => R::ESP,
        x if x == R::EIP as i32 => R::EIP,
        x if x == R::EFLAGS as i32 => R::EFLAGS,
        x if x == R::AX as i32 => R::AX,
        x if x == R::BX as i32 => R::BX,
        x if x == R::CX as i32 => R::CX,
        x if x == R::DX as i32 => R::DX,
        x if x == R::SI as i32 => R::SI,
        x if x == R::DI as i32 => R::DI,
        x if x == R::BP as i32 => R::BP,
        x if x == R::SP as i32 => R::SP,
        x if x == R::AL as i32 => R::AL,
        x if x == R::BL as i32 => R::BL,
        x if x == R::CL as i32 => R::CL,
        x if x == R::DL as i32 => R::DL,
        _ => return None,
    })
}

pub struct CpuEmulator {
    uc: GuestCpu<'static, ()>,
    observers: Vec<(HookHandle, Box<dyn EmulObserver>)>,
    code_hooks: Rc<RefCell<Vec<(u64, CodeHookFn)>>>,
    mem_hooks: Rc<RefCell<Vec<(u64, HookType, MemHookFn)>>>,
    next_handle: u64,
    handles: HashMap<u64, bool>,
    _hook_ids: Vec<UcHookId>,
}

impl CpuEmulator {
    pub fn new() -> AvResult<Self> {
        let mut uc: GuestCpu<'static, ()> =
            GuestCpu::new(Arch::X86, Mode::MODE_32).map_err(|e| {
                AvError::EmulatorInternal {
                    reason: format!("create guest CPU instance: {e}"),
                }
            })?;
        let code_hooks: Rc<RefCell<Vec<(u64, CodeHookFn)>>> = Rc::new(RefCell::new(Vec::new()));
        let mem_hooks: Rc<RefCell<Vec<(u64, HookType, MemHookFn)>>> =
            Rc::new(RefCell::new(Vec::new()));
        let ch = code_hooks.clone();
        let code_id = uc
            .add_code_hook(0, 0, move |_uc, address, size| {
                if let Ok(mut hooks) = ch.try_borrow_mut() {
                    for (_, hook) in hooks.iter_mut() {
                        hook(address, size);
                    }
                }
            })
            .map_err(|e| AvError::EmulatorInternal {
                reason: format!("add code hook: {e}"),
            })?;
        let mh = mem_hooks.clone();
        let mem_id = uc
            .add_mem_hook(UcHookType::MEM_ALL, 0, 0, move |_uc, _ty, address, size, value| {
                let mut handled = false;
                if let Ok(mut hooks) = mh.try_borrow_mut() {
                    for (_id, kind, hook) in hooks.iter_mut() {
                        if matches!(
                            kind,
                            HookType::MemReadInvalid | HookType::MemWriteInvalid | HookType::MemInvalid
                        ) && hook(address, size, value)
                        {
                            handled = true;
                        }
                    }
                }
                handled
            })
            .map_err(|e| AvError::EmulatorInternal {
                reason: format!("add mem hook: {e}"),
            })?;
        Ok(Self {
            uc,
            observers: Vec::new(),
            code_hooks,
            mem_hooks,
            next_handle: 1,
            handles: HashMap::new(),
            _hook_ids: vec![code_id, mem_id],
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
        self.uc
            .mem_map(base, span, map_prot(perms))
            .map_err(|e| AvError::EmulatorInternal {
                reason: format!("mem_map @{base:#x}+{span:#x}: {e:?}"),
            })?;
        Ok(())
    }

    fn setup_stack(&mut self, stack_addr: u64, stack_size: u64) -> AvResult<()> {
        self.map_region(stack_addr, stack_size, 7)?;
        let esp = stack_addr + stack_size / 2;
        self.uc
            .reg_write(RegisterX86::ESP, esp)
            .map_err(|e| AvError::EmulatorInternal {
                reason: format!("write ESP: {e:?}"),
            })?;
        self.uc
            .reg_write(RegisterX86::EBP, esp)
            .map_err(|e| AvError::EmulatorInternal {
                reason: format!("write EBP: {e:?}"),
            })?;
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

impl Default for CpuEmulator {
    fn default() -> Self {
        Self::new().expect("failed to create the guest CPU instance")
    }
}

impl Emulator for CpuEmulator {
    fn read_register(&self, reg: u32) -> AvResult<u64> {
        let r = map_reg(reg).ok_or_else(|| AvError::EmulatorInternal {
            reason: format!("unsupported register {reg}"),
        })?;
        self.uc.reg_read(r).map_err(|e| AvError::EmulatorInternal {
            reason: format!("reg_read: {e:?}"),
        })
    }

    fn write_register(&mut self, reg: u32, value: u64) -> AvResult<()> {
        let r = map_reg(reg).ok_or_else(|| AvError::EmulatorInternal {
            reason: format!("unsupported register {reg}"),
        })?;
        self.uc
            .reg_write(r, value)
            .map_err(|e| AvError::EmulatorInternal {
                reason: format!("reg_write: {e:?}"),
            })
    }

    fn read_memory(&self, addr: u64, size: usize) -> AvResult<Vec<u8>> {
        let mut buf = vec![0u8; size];
        self.uc.mem_read(addr, &mut buf).map_err(|e| {
            AvError::EmulatorInternal {
                reason: format!("mem_read @{addr:#x}: {e:?}"),
            }
        })?;
        Ok(buf)
    }

    fn write_memory(&mut self, addr: u64, data: &[u8]) -> AvResult<()> {
        self.uc.mem_write(addr, data).map_err(|e| AvError::EmulatorInternal {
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
        self.uc
            .mem_write(mapped_addr, code)
            .map_err(|e| AvError::EmulatorInternal {
                reason: format!("write code: {e:?}"),
            })?;
        let eff_stack = if stack_reserve > 0 { stack_reserve as u64 } else { STACK_SIZE };
        self.setup_stack(STACK_ADDR, eff_stack)?;
        self.notify_starting()?;
        let end_addr = mapped_addr + code.len() as u64;
        let result = self.uc.emu_start(
            start_addr,
            end_addr,
            TIMEOUT_US,
            max_instructions as usize,
        );
        self.notify_stopped()?;
        result.map_err(|e| AvError::EmulatorInternal {
            reason: format!("emu_start: {e:?}"),
        })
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
        self.uc
            .mem_write(image_base, raw)
            .map_err(|e| AvError::EmulatorInternal {
                reason: format!("write PE: {e:?}"),
            })?;
        let start_addr = match origin {
            EmulateOrigin::FromImageBase => image_base + rva_offset as u64,
            EmulateOrigin::FromEntryPoint => pe.entry_point_va() as u64 + rva_offset as u64,
        };
        self.setup_stack(STACK_ADDR, STACK_SIZE)?;
        self.notify_starting()?;
        let end_addr = image_base + image_size;
        let result = self.uc.emu_start(
            start_addr,
            end_addr,
            TIMEOUT_US,
            max_instructions as usize,
        );
        self.notify_stopped()?;
        result.map_err(|e| AvError::EmulatorInternal {
            reason: format!("emu_start PE: {e:?}"),
        })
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
        self.code_hooks.borrow_mut().push((handle.0, hook));
        self.handles.insert(handle.0, true);
        Ok(handle)
    }

    fn add_mem_hook(&mut self, hook_type: HookType, hook: MemHookFn) -> AvResult<HookHandle> {
        if matches!(hook_type, HookType::Code) {
            return Err(AvError::InvalidArgument);
        }
        let handle = self.alloc_handle();
        self.mem_hooks
            .borrow_mut()
            .push((handle.0, hook_type, hook));
        self.handles.insert(handle.0, false);
        Ok(handle)
    }

    fn remove_hook(&mut self, handle: HookHandle) -> AvResult<()> {
        match self.handles.remove(&handle.0) {
            Some(true) => self.code_hooks.borrow_mut().retain(|(h, _)| *h != handle.0),
            Some(false) => self
                .mem_hooks
                .borrow_mut()
                .retain(|(h, _, _)| *h != handle.0),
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
        assert!(CpuEmulator::new().is_ok());
    }

    #[test]
    fn read_write_register() {
        let mut emu = CpuEmulator::new().unwrap();
        emu.map_region(0x1000, 0x1000, 7).unwrap();
        emu.write_register(RegisterX86::EAX as u32, 0xDEAD_BEEF).unwrap();
        assert_eq!(emu.read_register(RegisterX86::EAX as u32).unwrap(), 0xDEAD_BEEF);
    }

    #[test]
    fn read_write_memory() {
        let mut emu = CpuEmulator::new().unwrap();
        emu.map_region(0x2000, 0x1000, 7).unwrap();
        emu.write_memory(0x2000, b"hello").unwrap();
        assert_eq!(emu.read_memory(0x2000, 5).unwrap(), b"hello");
    }
}
