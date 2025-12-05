use anyhow::{anyhow, Result};
use goblin::elf::{Elf, program_header::PT_LOAD};
use unicorn_engine::{Unicorn, RegisterARM64};
use unicorn_engine::unicorn_const::{Arch, Mode};
pub use unicorn_engine::Prot;
use std::fs;
use std::cell::RefCell;
use std::rc::Rc;

pub mod proto;
pub mod trace;

pub use trace::{TraceReader, MemReplay, ExternalReturnsReplay, InstructionReplay};

pub struct Emulator<'a> {
    uc: Unicorn<'a, ()>,
    base_addr: u64,
    stack_base: u64,
    stack_size: u64,
}

impl<'a> Emulator<'a> {
    pub fn new_arm64() -> Result<Self> {
        let uc = Unicorn::new(Arch::ARM64, Mode::LITTLE_ENDIAN)
            .map_err(|e| anyhow!("Failed to create unicorn instance: {:?}", e))?;

        Ok(Self {
            uc,
            base_addr: 0,
            stack_base: 0,
            stack_size: 0,
        })
    }

    pub fn load_so(&mut self, so_path: &str, base_addr: u64) -> Result<()> {
        let data = fs::read(so_path)?;
        let elf = Elf::parse(&data)?;

        self.base_addr = base_addr;

        for ph in elf.program_headers.iter() {
            if ph.p_type == PT_LOAD {
                let seg_addr = base_addr + ph.p_vaddr;
                let seg_size = ph.p_memsz as usize;
                let file_offset = ph.p_offset as usize;
                let file_size = ph.p_filesz as usize;

                let aligned_addr = seg_addr & !0xFFF;
                let aligned_size = (((seg_addr - aligned_addr) + seg_size as u64 + 0xFFF) & !0xFFF) as usize;

                let mut perm = Prot::NONE;
                if ph.p_flags & 0x1 != 0 { perm |= Prot::EXEC; }
                if ph.p_flags & 0x2 != 0 { perm |= Prot::WRITE; }
                if ph.p_flags & 0x4 != 0 { perm |= Prot::READ; }

                self.uc.mem_map(aligned_addr, aligned_size as u64, perm)
                    .map_err(|e| anyhow!("Failed to map memory at 0x{:x}: {:?}", aligned_addr, e))?;

                if file_size > 0 {
                    let seg_data = &data[file_offset..file_offset + file_size];
                    self.uc.mem_write(seg_addr, seg_data)
                        .map_err(|e| anyhow!("Failed to write segment data: {:?}", e))?;
                }

                println!("[+] Loaded segment: 0x{:016x} - 0x{:016x} (size: 0x{:x}, perm: {:?})",
                    seg_addr, seg_addr + seg_size as u64, seg_size, perm);
            }
        }

        println!("[+] SO loaded at base: 0x{:016x}", base_addr);
        Ok(())
    }

    pub fn setup_stack(&mut self, stack_base: u64, stack_size: u64) -> Result<()> {
        self.stack_base = stack_base;
        self.stack_size = stack_size;

        let stack_bottom = stack_base - stack_size;
        let aligned_bottom = stack_bottom & !0xFFF;
        let aligned_size = ((stack_size as usize) + 0xFFF) & !0xFFF;

        self.uc.mem_map(aligned_bottom, aligned_size as u64, Prot::READ | Prot::WRITE)
            .map_err(|e| anyhow!("Failed to map stack memory: {:?}", e))?;

        self.uc.reg_write(RegisterARM64::SP, stack_base-0x80)
            .map_err(|e| anyhow!("Failed to set SP: {:?}", e))?;

        println!("[+] Stack setup: 0x{:016x} - 0x{:016x} (size: 0x{:x})",
            stack_bottom, stack_base, stack_size);
        println!("[+] SP = 0x{:016x}", stack_base);

        Ok(())
    }

    pub fn set_reg(&mut self, reg: RegisterARM64, value: u64) -> Result<()> {
        self.uc.reg_write(reg, value)
            .map_err(|e| anyhow!("Failed to set register: {:?}", e))?;
        Ok(())
    }

    pub fn get_reg(&self, reg: RegisterARM64) -> Result<u64> {
        self.uc.reg_read(reg)
            .map_err(|e| anyhow!("Failed to read register: {:?}", e))
    }

    pub fn mem_write(&mut self, addr: u64, data: &[u8]) -> Result<()> {
        self.uc.mem_write(addr, data)
            .map_err(|e| anyhow!("Failed to write memory: {:?}", e))
    }

    pub fn mem_read(&self, addr: u64, size: usize) -> Result<Vec<u8>> {
        self.uc.mem_read_as_vec(addr, size)
            .map_err(|e| anyhow!("Failed to read memory: {:?}", e))
    }

    pub fn map_memory(&mut self, addr: u64, size: usize, perm: Prot) -> Result<()> {
        let aligned_addr = addr & !0xFFF;
        let aligned_size = (size + 0xFFF) & !0xFFF;

        self.uc.mem_map(aligned_addr, aligned_size as u64, perm)
            .map_err(|e| anyhow!("Failed to map memory: {:?}", e))
    }

    pub fn emulate(&mut self, entry: u64, end: u64, timeout: u64, count: usize) -> Result<()> {
        println!("[*] Starting emulation at 0x{:016x}", entry);

        self.uc.emu_start(entry, end, timeout, count)
            .map_err(|e| anyhow!("Emulation error: {:?}", e))?;

        println!("[+] Emulation finished");
        Ok(())
    }

    pub fn step(&mut self) -> Result<u64> {
        let pc = self.uc.reg_read(RegisterARM64::PC)
            .map_err(|e| anyhow!("Failed to read PC: {:?}", e))?;

        // 忽略 emu_start 的错误，因为 hook 可能已经处理了 (如 external call)
        // hook 中会设置新的 PC 并调用 emu_stop()
        let _ = self.uc.emu_start(pc, 0, 0, 1);

        // 总是读取当前 PC，即使 emu_start 返回错误
        self.uc.reg_read(RegisterARM64::PC)
            .map_err(|e| anyhow!("Failed to read PC: {:?}", e))
    }

    pub fn add_code_hook<F>(&mut self, begin: u64, end: u64, callback: F) -> Result<()>
    where
        F: FnMut(&mut Unicorn<'_, ()>, u64, u32) + 'a,
    {
        self.uc.add_code_hook(begin, end, callback)
            .map_err(|e| anyhow!("Failed to add code hook: {:?}", e))?;
        Ok(())
    }

    pub fn add_mem_hook<F>(
        &mut self,
        hook_type: unicorn_engine::unicorn_const::HookType,
        begin: u64,
        end: u64,
        callback: F,
    ) -> Result<()>
    where
        F: FnMut(&mut Unicorn<'_, ()>, unicorn_engine::unicorn_const::MemType, u64, usize, i64) -> bool + 'a,
    {
        self.uc.add_mem_hook(hook_type, begin, end, callback)
            .map_err(|e| anyhow!("Failed to add mem hook: {:?}", e))?;
        Ok(())
    }

    pub fn inner_mut(&mut self) -> &mut Unicorn<'a, ()> {
        &mut self.uc
    }

    pub fn base_addr(&self) -> u64 {
        self.base_addr
    }

    pub fn mem_regions(&self) -> Result<Vec<(u64, u64, u32)>> {
        self.uc.mem_regions()
            .map(|regions| {
                regions.into_iter()
                    .map(|r| (r.begin, r.end, r.perms))
                    .collect()
            })
            .map_err(|e| anyhow!("Failed to get memory regions: {:?}", e))
    }

    /// Reset emulator to initial state (recreate unicorn instance)
    pub fn reset(&mut self) -> Result<()> {
        // Create a new unicorn instance
        let uc = Unicorn::new(Arch::ARM64, Mode::LITTLE_ENDIAN)
            .map_err(|e| anyhow!("Failed to create unicorn instance: {:?}", e))?;

        self.uc = uc;
        self.base_addr = 0;
        self.stack_base = 0;
        self.stack_size = 0;

        println!("[+] Emulator reset to initial state");
        Ok(())
    }

    /// 安装未映射内存写入处理hook，自动映射0x1000大小的内存
    pub fn setup_unmapped_write_handler(&mut self) -> Result<()> {
        use unicorn_engine::unicorn_const::HookType;

        self.uc.add_mem_hook(HookType::MEM_WRITE_UNMAPPED, 0, u64::MAX, |uc, _mem_type, addr, _size, _value| {
            let aligned_addr = addr & !0xFFF;
            println!("[*] Auto-mapping unmapped write: addr=0x{:x} -> aligned=0x{:x}, size=0x1000", addr, aligned_addr);

            match uc.mem_map(aligned_addr, 0x1000, Prot::READ | Prot::WRITE) {
                Ok(_) => {
                    println!("[+] Mapped 0x{:x} - 0x{:x} (RW)", aligned_addr, aligned_addr + 0x1000);
                    true  // 返回true继续执行
                }
                Err(e) => {
                    eprintln!("[!] Failed to auto-map memory at 0x{:x}: {:?}", aligned_addr, e);
                    false // 返回false停止执行
                }
            }
        }).map_err(|e| anyhow!("Failed to add unmapped write hook: {:?}", e))?;

        println!("[+] Unmapped write handler installed");
        Ok(())
    }

    /// 安装外部调用处理hook，当跳转到未映射地址时，从日志获取返回值并跳过
    pub fn setup_external_returns_handler(&mut self, ext_returns: Rc<RefCell<ExternalReturnsReplay>>) -> Result<()> {
        use unicorn_engine::unicorn_const::HookType;

        // 用于在 code hook 中记录最后执行的 PC
        let last_pc = Rc::new(RefCell::new(0u64));
        let last_pc_for_code = Rc::clone(&last_pc);
        let last_pc_for_fetch = Rc::clone(&last_pc);

        // 添加 code hook，在每条指令执行前记录 PC
        self.uc.add_code_hook(0, u64::MAX, move |_uc, addr, _size| {
            *last_pc_for_code.borrow_mut() = addr;
        }).map_err(|e| anyhow!("Failed to add code hook for PC tracking: {:?}", e))?;

        self.uc.add_mem_hook(HookType::MEM_FETCH_UNMAPPED, 0, u64::MAX, move |uc, _mem_type, addr, _size, _value| {
            // MEM_FETCH_UNMAPPED 时：
            // - 使用 code hook 记录的 last_pc 作为调用指令地址
            // - addr 是目标未映射地址（外部函数地址）
            // - 返回地址 = last_pc + 4（ARM64指令固定4字节）

            let call_pc = *last_pc_for_fetch.borrow();
            let return_addr = uc.reg_read(RegisterARM64::LR).unwrap();

            println!("[*] External call: PC=0x{:x} -> target=0x{:x}, return_addr=0x{:x}", call_pc, addr, return_addr);

            let mut ext = ext_returns.borrow_mut();

            if let Some(ret_value) = ext.get_return_value(return_addr) {
                println!("[+] Found external return: return_addr=0x{:x} -> x0=0x{:x}", return_addr, ret_value);

                // 设置返回值到X0
                if let Err(e) = uc.reg_write(RegisterARM64::X0, ret_value) {
                    eprintln!("[!] Failed to set X0: {:?}", e);
                    return false;
                }

                // 设置PC到返回地址（跳过外部调用）
                if let Err(e) = uc.reg_write(RegisterARM64::PC, return_addr) {
                    eprintln!("[!] Failed to set PC: {:?}", e);
                    return false;
                }

                true
            } else {
                eprintln!("[!] No external return record for return_addr=0x{:x}", return_addr);
                false // 停止执行
            }
        }).map_err(|e| anyhow!("Failed to add external returns hook: {:?}", e))?;

        println!("[+] External returns handler installed");
        Ok(())
    }

    pub fn setup_mem_replay(&mut self, replay: Rc<RefCell<MemReplay>>) -> Result<()> {
        let _ = self.setup_unmapped_write_handler();
        use unicorn_engine::unicorn_const::HookType;

        // 共享 replay 给两个 hook
        let replay_unmapped = Rc::clone(&replay);
        let replay_read = replay;

        // 处理读取未映射内存：先映射，再做trace匹配写入
        self.uc.add_mem_hook(HookType::MEM_READ_UNMAPPED, 0, u64::MAX, move |uc, _mem_type, addr, size, _value| {
            let aligned_addr = addr & !0xFFF;
            println!("[*] Auto-mapping unmapped read: addr=0x{:x} -> aligned=0x{:x}, size=0x1000", addr, aligned_addr);

            // 先映射内存
            if let Err(e) = uc.mem_map(aligned_addr, 0x1000, Prot::READ | Prot::WRITE) {
                eprintln!("[!] Failed to auto-map memory at 0x{:x}: {:?}", aligned_addr, e);
                return false;
            }
            println!("[+] Mapped 0x{:x} - 0x{:x} (RW)", aligned_addr, aligned_addr + 0x1000);

            // 做trace匹配写入（与MEM_READ相同逻辑）
            // let pc = uc.reg_read(RegisterARM64::PC).unwrap_or(0);
            // let mut replay = replay_unmapped.borrow_mut();
            //
            // match replay.try_match(pc, addr, size as u32) {
            //     Some(access) => {
            //         let bytes = match access.size {
            //             1 => (access.value as u8).to_le_bytes().to_vec(),
            //             2 => (access.value as u16).to_le_bytes().to_vec(),
            //             4 => (access.value as u32).to_le_bytes().to_vec(),
            //             8 => access.value.to_le_bytes().to_vec(),
            //             _ => {
            //                 eprintln!("[FATAL] Invalid access size: {}", access.size);
            //                 uc.emu_stop().ok();
            //                 return false;
            //             }
            //         };
            //         let _ = uc.mem_write(addr, &bytes);
            //     }
            //     None => {
            //         if let Some(expected) = replay.peek() {
            //             eprintln!("[FATAL] Trace mismatch at PC=0x{:x}", pc);
            //             eprintln!("  Expected: inst=0x{:x} addr=0x{:x} size={}",
            //                 expected.inst_addr, expected.access_addr, expected.size);
            //             eprintln!("  Got:      inst=0x{:x} addr=0x{:x} size={}",
            //                 pc, addr, size);
            //         } else {
            //             eprintln!("[FATAL] Trace exhausted at PC=0x{:x} addr=0x{:x}", pc, addr);
            //         }
            //         uc.emu_stop().ok();
            //         return false;
            //     }
            // }
            true
        }).map_err(|e| anyhow!("Failed to add unmapped read hook: {:?}", e))?;

        // 处理已映射内存的读取
        self.uc.add_mem_hook(HookType::MEM_READ, 0, u64::MAX, move |uc, _mem_type, addr, size, _value| {
            let pc = uc.reg_read(RegisterARM64::PC).unwrap_or(0);
            let mut replay = replay_read.borrow_mut();
            println!("mem read: addr=0x{:x} - 0x{:x} (RW)", pc, addr);

            match replay.try_match(pc, addr, size as u32) {
                Some(access) => {
                    let bytes = match access.size {
                        1 => (access.value as u8).to_le_bytes().to_vec(),
                        2 => (access.value as u16).to_le_bytes().to_vec(),
                        4 => (access.value as u32).to_le_bytes().to_vec(),
                        8 => access.value.to_le_bytes().to_vec(),
                        _ => {
                            eprintln!("[FATAL] Invalid access size: {}", access.size);
                            uc.emu_stop().ok();
                            return false;
                        }
                    };
                    let _ = uc.mem_write(addr, &bytes);
                }
                None => {
                    if let Some(expected) = replay.peek() {
                        eprintln!("[FATAL] Trace mismatch at PC=0x{:x}", pc);
                        eprintln!("  Expected: inst=0x{:x} addr=0x{:x} size={}",
                            expected.inst_addr, expected.access_addr, expected.size);
                        eprintln!("  Got:      inst=0x{:x} addr=0x{:x} size={}",
                            pc, addr, size);
                    } else {
                        eprintln!("[FATAL] Trace exhausted at PC=0x{:x} addr=0x{:x}", pc, addr);
                    }
                    uc.emu_stop().ok();
                    return false;
                }
            }
            true
        }).map_err(|e| anyhow!("Failed to add replay hook: {:?}", e))?;
        Ok(())
    }

    /// 安装指令执行日志验证 hook
    /// 在每条指令执行时验证 PC 是否与日志匹配，不匹配时停止执行
    pub fn setup_instruction_trace(&mut self, inst_trace: Rc<RefCell<InstructionReplay>>) -> Result<()> {
        self.uc.add_code_hook(0, u64::MAX, move |uc, addr, _size| {
            let mut trace = inst_trace.borrow_mut();

            // 验证当前 PC 是否与日志匹配
            match trace.verify_and_consume(addr) {
                Ok(true) => {
                    // 匹配成功，继续执行
                }
                Ok(false) => {
                    // 日志已耗尽
                    eprintln!("[FATAL] Instruction trace exhausted at PC=0x{:x}", addr);
                    uc.emu_stop().ok();
                }
                Err(e) => {
                    // 不匹配
                    eprintln!("[FATAL] {}", e);
                    uc.emu_stop().ok();
                }
            }
        }).map_err(|e| anyhow!("Failed to add instruction trace hook: {:?}", e))?;

        println!("[+] Instruction trace validation hook installed");
        Ok(())
    }
}
