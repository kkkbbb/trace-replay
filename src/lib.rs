use anyhow::{anyhow, Result};
use goblin::elf::{program_header::PT_LOAD, Elf};
use std::cell::RefCell;
use std::collections::HashMap;
use std::fs;
use std::rc::Rc;
use unicorn_engine::unicorn_const::{Arch, Mode};
pub use unicorn_engine::Prot;
use unicorn_engine::{RegisterARM64, Unicorn};

pub mod proto;
pub mod trace;

pub use trace::{
    load_dynamic_exec_regions, load_trace_bundle_metadata, load_trace_context, DynamicExecRegion,
    ExternalReturnsReplay, InstructionReplay, MemReplay, TraceBundleMetadata, TraceContext,
    TraceReader,
};

/// 内存访问记录
#[derive(Clone, Debug)]
pub struct MemAccessRecord {
    pub pc: u64,    // 执行访问的指令地址
    pub addr: u64,  // 被访问的内存地址
    pub value: u64, // 读取或写入的值
    pub size: u32,  // 访问大小 (1, 2, 4, 8)
}

/// 内存访问历史记录存储
pub struct MemAccessHistory {
    /// 读取历史: 内存地址 -> 访问记录列表
    pub read_history: HashMap<u64, Vec<MemAccessRecord>>,
    /// 写入历史: 内存地址 -> 访问记录列表
    pub write_history: HashMap<u64, Vec<MemAccessRecord>>,
}

impl MemAccessHistory {
    pub fn new() -> Self {
        Self {
            read_history: HashMap::new(),
            write_history: HashMap::new(),
        }
    }

    pub fn record_read(&mut self, pc: u64, addr: u64, value: u64, size: u32) {
        let record = MemAccessRecord {
            pc,
            addr,
            value,
            size,
        };
        self.read_history.entry(addr).or_default().push(record);
    }

    pub fn record_write(&mut self, pc: u64, addr: u64, value: u64, size: u32) {
        let record = MemAccessRecord {
            pc,
            addr,
            value,
            size,
        };
        self.write_history.entry(addr).or_default().push(record);
    }

    pub fn query_reads(&self, addr: u64) -> Vec<MemAccessRecord> {
        // 先尝试精确匹配
        if let Some(records) = self.read_history.get(&addr) {
            return records.clone();
        }
        // 精确匹配失败，查找覆盖该地址的记录
        self.find_covering_records(&self.read_history, addr)
    }

    pub fn query_writes(&self, addr: u64) -> Vec<MemAccessRecord> {
        // 先尝试精确匹配
        if let Some(records) = self.write_history.get(&addr) {
            return records.clone();
        }
        // 精确匹配失败，查找覆盖该地址的记录
        self.find_covering_records(&self.write_history, addr)
    }

    /// 查找覆盖目标地址的记录
    /// 遍历历史记录，找到 record.addr <= target_addr < record.addr + record.size 的记录
    fn find_covering_records(
        &self,
        history: &HashMap<u64, Vec<MemAccessRecord>>,
        target_addr: u64,
    ) -> Vec<MemAccessRecord> {
        let mut result = Vec::new();

        // 遍历所有记录，查找覆盖目标地址的
        for records in history.values() {
            for record in records {
                // 检查该记录是否覆盖目标地址
                // record.addr <= target_addr < record.addr + record.size
                let end_addr = record.addr + record.size as u64;
                if record.addr <= target_addr && target_addr < end_addr {
                    result.push(record.clone());
                }
            }
        }

        result
    }

    pub fn clear(&mut self) {
        self.read_history.clear();
        self.write_history.clear();
    }
}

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
                let aligned_size =
                    (((seg_addr - aligned_addr) + seg_size as u64 + 0xFFF) & !0xFFF) as usize;

                let mut perm = Prot::NONE;
                if ph.p_flags & 0x1 != 0 {
                    perm |= Prot::EXEC;
                }
                if ph.p_flags & 0x2 != 0 {
                    perm |= Prot::WRITE;
                }
                if ph.p_flags & 0x4 != 0 {
                    perm |= Prot::READ;
                }

                self.uc
                    .mem_map(aligned_addr, aligned_size as u64, perm)
                    .map_err(|e| {
                        anyhow!("Failed to map memory at 0x{:x}: {:?}", aligned_addr, e)
                    })?;

                if file_size > 0 {
                    let seg_data = &data[file_offset..file_offset + file_size];
                    self.uc
                        .mem_write(seg_addr, seg_data)
                        .map_err(|e| anyhow!("Failed to write segment data: {:?}", e))?;
                }

                println!(
                    "[+] Loaded segment: 0x{:016x} - 0x{:016x} (size: 0x{:x}, perm: {:?})",
                    seg_addr,
                    seg_addr + seg_size as u64,
                    seg_size,
                    perm
                );
            }
        }

        println!("[+] SO loaded at base: 0x{:016x}", base_addr);
        Ok(())
    }

    pub fn setup_stack(&mut self, stack_base: u64, stack_size: u64) -> Result<()> {
        self.stack_base = stack_base;
        self.stack_size = stack_size;

        let stack_bottom = stack_base.saturating_sub(stack_size);
        let aligned_bottom = stack_bottom & !0xFFF;
        let aligned_size = ((stack_size as usize) + 0xFFF) & !0xFFF;

        self.uc
            .mem_map(
                aligned_bottom,
                aligned_size as u64,
                Prot::READ | Prot::WRITE,
            )
            .map_err(|e| anyhow!("Failed to map stack memory: {:?}", e))?;

        self.uc
            .reg_write(RegisterARM64::SP, stack_base - 0x80)
            .map_err(|e| anyhow!("Failed to set SP: {:?}", e))?;

        println!(
            "[+] Stack setup: 0x{:016x} - 0x{:016x} (size: 0x{:x})",
            stack_bottom, stack_base, stack_size
        );
        println!("[+] SP = 0x{:016x}", stack_base);

        Ok(())
    }

    pub fn set_reg(&mut self, reg: RegisterARM64, value: u64) -> Result<()> {
        self.uc
            .reg_write(reg, value)
            .map_err(|e| anyhow!("Failed to set register: {:?}", e))?;
        Ok(())
    }

    pub fn get_reg(&self, reg: RegisterARM64) -> Result<u64> {
        self.uc
            .reg_read(reg)
            .map_err(|e| anyhow!("Failed to read register: {:?}", e))
    }

    pub fn mem_write(&mut self, addr: u64, data: &[u8]) -> Result<()> {
        self.uc
            .mem_write(addr, data)
            .map_err(|e| anyhow!("Failed to write memory: {:?}", e))
    }

    pub fn mem_read(&self, addr: u64, size: usize) -> Result<Vec<u8>> {
        self.uc
            .mem_read_as_vec(addr, size)
            .map_err(|e| anyhow!("Failed to read memory: {:?}", e))
    }

    pub fn map_memory(&mut self, addr: u64, size: usize, perm: Prot) -> Result<()> {
        let aligned_addr = addr & !0xFFF;
        let aligned_size = (size + 0xFFF) & !0xFFF;

        self.uc
            .mem_map(aligned_addr, aligned_size as u64, perm)
            .map_err(|e| anyhow!("Failed to map memory: {:?}", e))
    }

    pub fn emulate(&mut self, entry: u64, end: u64, timeout: u64, count: usize) -> Result<()> {
        println!("[*] Starting emulation at 0x{:016x}", entry);

        self.uc
            .emu_start(entry, end, timeout, count)
            .map_err(|e| anyhow!("Emulation error: {:?}", e))?;

        println!("[+] Emulation finished");
        Ok(())
    }

    pub fn step(&mut self) -> Result<u64> {
        let pc = self
            .uc
            .reg_read(RegisterARM64::PC)
            .map_err(|e| anyhow!("Failed to read PC: {:?}", e))?;

        // 忽略 emu_start 的错误，因为 hook 可能已经处理了 (如 external call)
        // hook 中会设置新的 PC 并调用 emu_stop()
        let _ = self.uc.emu_start(pc, 0, 0, 1);

        // 总是读取当前 PC，即使 emu_start 返回错误
        self.uc
            .reg_read(RegisterARM64::PC)
            .map_err(|e| anyhow!("Failed to read PC: {:?}", e))
    }

    /// 执行到目标地址，忽略 hook 引起的错误（如 external call）
    /// 返回 (final_pc, steps_executed)
    pub fn emulate_to(&mut self, target: u64, max_count: usize) -> Result<(u64, u64)> {
        let max = if max_count == 0 {
            usize::MAX
        } else {
            max_count
        };
        let mut count: u64 = 0;

        loop {
            let pc = self
                .uc
                .reg_read(RegisterARM64::PC)
                .map_err(|e| anyhow!("Failed to read PC: {:?}", e))?;

            if pc == target {
                return Ok((pc, count));
            }

            if count >= max as u64 {
                return Ok((pc, count));
            }

            // 像 step() 一样忽略错误
            let _ = self.uc.emu_start(pc, target, 0, 1);
            count += 1;

            let new_pc = self
                .uc
                .reg_read(RegisterARM64::PC)
                .map_err(|e| anyhow!("Failed to read PC: {:?}", e))?;

            // 检测 stuck
            if new_pc == pc {
                return Err(anyhow!("PC stuck at 0x{:X}", pc));
            }
        }
    }

    pub fn add_code_hook<F>(&mut self, begin: u64, end: u64, callback: F) -> Result<()>
    where
        F: FnMut(&mut Unicorn<'_, ()>, u64, u32) + 'a,
    {
        self.uc
            .add_code_hook(begin, end, callback)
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
        F: FnMut(
                &mut Unicorn<'_, ()>,
                unicorn_engine::unicorn_const::MemType,
                u64,
                usize,
                i64,
            ) -> bool
            + 'a,
    {
        self.uc
            .add_mem_hook(hook_type, begin, end, callback)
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
        self.uc
            .mem_regions()
            .map(|regions| {
                regions
                    .into_iter()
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
                    println!("[+] Mapped 0x{:x} - 0x{:x} (RW)", aligned_addr, aligned_addr.wrapping_add(0x1000));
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
    pub fn setup_external_returns_handler(
        &mut self,
        ext_returns: Rc<RefCell<ExternalReturnsReplay>>,
        instruction_trace: Option<Rc<RefCell<InstructionReplay>>>,
    ) -> Result<()> {
        use unicorn_engine::unicorn_const::HookType;

        // 用于在 code hook 中记录最后执行的 PC
        let last_pc = Rc::new(RefCell::new(0u64));
        let last_pc_for_code = Rc::clone(&last_pc);
        let last_pc_for_fetch = Rc::clone(&last_pc);
        let trace_for_fetch = instruction_trace.clone();

        // 添加 code hook，在每条指令执行前记录 PC
        self.uc
            .add_code_hook(0, u64::MAX, move |_uc, addr, _size| {
                *last_pc_for_code.borrow_mut() = addr;
            })
            .map_err(|e| anyhow!("Failed to add code hook for PC tracking: {:?}", e))?;

        self.uc.add_mem_hook(HookType::MEM_FETCH_UNMAPPED, 0, u64::MAX, move |uc, _mem_type, addr, _size, _value| {
            // MEM_FETCH_UNMAPPED 时：
            // - 使用 code hook 记录的 last_pc 作为调用指令地址
            // - addr 是目标未映射地址（外部函数地址）
            // - 优先使用 trace 中的下一条预期 PC 作为恢复地址，避免 PAC/LR 差异

            let call_pc = *last_pc_for_fetch.borrow();
            let return_addr = uc.reg_read(RegisterARM64::LR).unwrap();
            let trace_resume = trace_for_fetch
                .as_ref()
                .and_then(|trace| trace.borrow_mut().peek().ok().flatten());

            println!(
                "[*] External call: PC=0x{:x} -> target=0x{:x}, return_addr=0x{:x}, trace_resume={}",
                call_pc,
                addr,
                return_addr,
                trace_resume
                    .map(|pc| format!("0x{:x}", pc))
                    .unwrap_or_else(|| "<none>".to_string())
            );

            let mut ext = ext_returns.borrow_mut();

            let mut resume_addr = return_addr;
            let mut return_value = ext.get_return_value(return_addr);

            if return_value.is_none() {
                if let Some(expected_pc) = trace_resume {
                    resume_addr = expected_pc;
                    return_value = ext.get_return_value(expected_pc);
                }
            }

            if let Some(ret_value) = return_value {
                println!("[+] Found external return: resume=0x{:x} -> x0=0x{:x}", resume_addr, ret_value);
                if let Err(e) = uc.reg_write(RegisterARM64::X0, ret_value) {
                    eprintln!("[!] Failed to set X0: {:?}", e);
                    return false;
                }
            } else if trace_resume.is_some() {
                println!("[+] Trace-guided resume without return override: resume=0x{:x}", resume_addr);
            } else {
                eprintln!("[!] No external return record for return_addr=0x{:x}", return_addr);
                return false;
            }

            if let Err(e) = uc.reg_write(RegisterARM64::PC, resume_addr) {
                eprintln!("[!] Failed to set PC: {:?}", e);
                return false;
            }

            true
        }).map_err(|e| anyhow!("Failed to add external returns hook: {:?}", e))?;

        println!("[+] External returns handler installed");
        Ok(())
    }

    pub fn setup_mem_replay(
        &mut self,
        replay: Rc<RefCell<MemReplay>>,
        history: Rc<RefCell<MemAccessHistory>>,
    ) -> Result<()> {
        let _ = self.setup_unmapped_write_handler();
        use unicorn_engine::unicorn_const::HookType;

        // 共享 replay 给两个 hook
        // let replay_unmapped = Rc::clone(&replay);
        let replay_read = replay;
        let history_read = history;

        // 处理读取未映射内存：先映射，再做trace匹配写入
        self.uc.add_mem_hook(HookType::MEM_READ_UNMAPPED, 0, u64::MAX, move |uc, _mem_type, addr, _size, _value| {
            let aligned_addr = addr & !0xFFF;
            println!("[*] Auto-mapping unmapped read: addr=0x{:x} -> aligned=0x{:x}, size=0x1000", addr, aligned_addr);

            // 先映射内存
            if let Err(e) = uc.mem_map(aligned_addr, 0x1000, Prot::READ | Prot::WRITE) {
                eprintln!("[!] Failed to auto-map memory at 0x{:x}: {:?}", aligned_addr, e);
                return false;
            }
            println!("[+] Mapped 0x{:x} - 0x{:x} (RW)", aligned_addr, aligned_addr + 0x1000);

            true
        }).map_err(|e| anyhow!("Failed to add unmapped read hook: {:?}", e))?;

        // 处理已映射内存的读取
        self.uc
            .add_mem_hook(
                HookType::MEM_READ,
                0,
                u64::MAX,
                move |uc, _mem_type, addr, size, _value| {
                    let pc = uc.reg_read(RegisterARM64::PC).unwrap_or(0);
                    let mut replay = replay_read.borrow_mut();
                    // println!("mem read: addr=0x{:x} - 0x{:x} (RW)", pc, addr);

                    match replay.try_match(pc, addr, size as u32) {
                        Some(access) => {
                            // 记录读取到历史
                            history_read.borrow_mut().record_read(
                                pc,
                                addr,
                                access.value,
                                access.size,
                            );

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
                                eprintln!(
                                    "  Expected: inst=0x{:x} addr=0x{:x} size={}",
                                    expected.inst_addr, expected.access_addr, expected.size
                                );
                                eprintln!(
                                    "  Got:      inst=0x{:x} addr=0x{:x} size={}",
                                    pc, addr, size
                                );
                            } else {
                                eprintln!(
                                    "[FATAL] Trace exhausted at PC=0x{:x} addr=0x{:x}",
                                    pc, addr
                                );
                            }
                            uc.emu_stop().ok();
                            return false;
                        }
                    }
                    true
                },
            )
            .map_err(|e| anyhow!("Failed to add replay hook: {:?}", e))?;
        Ok(())
    }

    /// 安装内存写入追踪 hook，记录所有内存写入到历史
    pub fn setup_mem_write_tracking(
        &mut self,
        history: Rc<RefCell<MemAccessHistory>>,
    ) -> Result<()> {
        use unicorn_engine::unicorn_const::HookType;

        self.uc
            .add_mem_hook(
                HookType::MEM_WRITE,
                0,
                u64::MAX,
                move |uc, _mem_type, addr, size, value| {
                    let pc = uc.reg_read(RegisterARM64::PC).unwrap_or(0);

                    // value 参数是 i64，根据 size 转换为正确的值
                    let actual_value = match size {
                        1 => (value as u8) as u64,
                        2 => (value as u16) as u64,
                        4 => (value as u32) as u64,
                        8 => value as u64,
                        _ => value as u64,
                    };

                    // 记录写入到历史
                    history
                        .borrow_mut()
                        .record_write(pc, addr, actual_value, size as u32);
                    true // 允许写入继续
                },
            )
            .map_err(|e| anyhow!("Failed to add mem write tracking hook: {:?}", e))?;

        println!("[+] Memory write tracking hook installed");
        Ok(())
    }

    /// 安装指令执行日志验证 hook
    /// 在每条指令执行时验证 PC 是否与日志匹配，不匹配时停止执行
    pub fn setup_instruction_trace(
        &mut self,
        inst_trace: Rc<RefCell<InstructionReplay>>,
    ) -> Result<()> {
        self.uc
            .add_code_hook(0, u64::MAX, move |uc, addr, _size| {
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
            })
            .map_err(|e| anyhow!("Failed to add instruction trace hook: {:?}", e))?;

        println!("[+] Instruction trace validation hook installed");
        Ok(())
    }
}
