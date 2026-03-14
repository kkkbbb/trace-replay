use anyhow::{anyhow, Result};
use replay::{
    load_dynamic_exec_regions, load_trace_bundle_metadata, load_trace_context, Emulator,
    ExternalReturnsReplay, InstructionReplay, MemAccessHistory, MemReplay, Prot,
    TraceBundleMetadata,
};
use std::cell::RefCell;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use unicorn_engine::RegisterARM64;

fn parse_hex(s: &str) -> Result<u64> {
    let s = s.trim_start_matches("0x").trim_start_matches("0X");
    Ok(u64::from_str_radix(s, 16)?)
}

fn prot_from_u32(p: u32) -> Prot {
    let mut prot = Prot::NONE;
    if p & 1 != 0 {
        prot |= Prot::READ;
    }
    if p & 2 != 0 {
        prot |= Prot::WRITE;
    }
    if p & 4 != 0 {
        prot |= Prot::EXEC;
    }
    prot
}

fn normalize_tbi_addr(addr: u64) -> u64 {
    addr & 0x00ff_ffff_ffff_ffff
}

fn reg_from_index(index: usize) -> Result<RegisterARM64> {
    Ok(match index {
        0..=28 => unsafe { std::mem::transmute::<u32, RegisterARM64>(index as u32 + 199) },
        29 => RegisterARM64::FP,
        30 => RegisterARM64::LR,
        _ => return Err(anyhow!("invalid register index {}", index)),
    })
}

fn q_reg_from_index(index: usize) -> Result<RegisterARM64> {
    Ok(unsafe {
        std::mem::transmute::<u32, RegisterARM64>(index as u32 + RegisterARM64::Q0 as u32)
    })
}

fn resolve_module_path(trace_path: &str, meta: &TraceBundleMetadata) -> Result<String> {
    let candidate = PathBuf::from(&meta.module_path);
    if candidate.exists() {
        return Ok(candidate.to_string_lossy().into_owned());
    }

    let module_name = Path::new(&meta.module_path).file_name().ok_or_else(|| {
        anyhow!(
            "invalid module_path in trace metadata: {}",
            meta.module_path
        )
    })?;
    let sibling = Path::new(trace_path)
        .parent()
        .ok_or_else(|| anyhow!("trace path has no parent: {}", trace_path))?
        .join(module_name);
    if sibling.exists() {
        return Ok(sibling.to_string_lossy().into_owned());
    }

    Err(anyhow!(
        "trace bundle metadata refers to module '{}', but it was not found at '{}' or '{}'",
        module_name.to_string_lossy(),
        meta.module_path,
        sibling.display()
    ))
}

fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let first = args.next().ok_or_else(|| {
        anyhow!("usage: replay-smoke <trace> | replay-smoke <so> <trace> <base_hex>")
    })?;
    let second = args.next();
    let third = args.next();

    let (so_path, trace_path, base) = match (second, third) {
        (None, None) => {
            let trace_path = first;
            let meta = load_trace_bundle_metadata(&trace_path)?.ok_or_else(|| {
                anyhow!("trace bundle metadata missing; use replay-smoke <so> <trace> <base_hex>")
            })?;
            let so_path = resolve_module_path(&trace_path, &meta)?;
            (so_path, trace_path, meta.module_base)
        }
        (Some(trace_path), Some(base_hex)) => (first, trace_path, parse_hex(&base_hex)?),
        _ => {
            return Err(anyhow!(
                "usage: replay-smoke <trace> | replay-smoke <so> <trace> <base_hex>"
            ));
        }
    };

    let dynamic_regions = load_dynamic_exec_regions(&trace_path)?;
    let mut counter = InstructionReplay::from_file(&trace_path)?;
    let entry = counter
        .peek()?
        .ok_or_else(|| anyhow!("instruction trace is empty"))?;
    let mut instruction_count = 0usize;
    let mut dynamic_inst_count = 0usize;
    while let Some(addr) = counter.consume()? {
        instruction_count += 1;
        let in_dyn = dynamic_regions
            .iter()
            .any(|r| addr >= r.start_addr && addr < r.end_addr);
        if in_dyn {
            dynamic_inst_count += 1;
        }
        println!(
            "  trace[{}]: {:#x}{}",
            instruction_count,
            addr,
            if in_dyn { " <== DYNAMIC" } else { "" }
        );
    }

    println!(
        "[*] replay-smoke: so={} trace={} base=0x{:x} entry=0x{:x} instructions={}",
        so_path, trace_path, base, entry, instruction_count
    );

    let trace_context = load_trace_context(&trace_path)?;
    let replay = Rc::new(RefCell::new(MemReplay::from_file(&trace_path)?));
    let ext_returns = Rc::new(RefCell::new(ExternalReturnsReplay::from_file(&trace_path)?));
    let inst_trace = Rc::new(RefCell::new(InstructionReplay::from_file(&trace_path)?));
    let history = Rc::new(RefCell::new(MemAccessHistory::new()));

    let mut emu = Emulator::new_arm64()?;
    emu.load_so(&so_path, base)?;
    if let Some(ctx) = trace_context {
        let sp = normalize_tbi_addr(ctx.sp);
        let stack_base = ((sp + 0x1000) + 0xfff) & !0xfff;
        emu.setup_stack(stack_base, 0x200000)?;
        for (idx, value) in ctx.x.iter().copied().enumerate().take(31) {
            let value = if idx == 29 { normalize_tbi_addr(value) } else { value };
            emu.set_reg(reg_from_index(idx)?, value)?;
        }
        emu.set_reg(RegisterARM64::SP, sp)?;
        emu.set_reg(RegisterARM64::PC, ctx.pc)?;
        emu.set_reg(RegisterARM64::NZCV, ctx.nzcv)?;
        emu.set_reg(RegisterARM64::TPIDR_EL0, normalize_tbi_addr(ctx.tpidr_el0))?;
        for i in 0..32 {
            if ctx.q.len() < (i + 1) * 2 {
                break;
            }
            let mut bytes = [0u8; 16];
            bytes[..8].copy_from_slice(&ctx.q[i * 2].to_le_bytes());
            bytes[8..].copy_from_slice(&ctx.q[i * 2 + 1].to_le_bytes());
            emu.inner_mut()
                .reg_write_long(q_reg_from_index(i)?, &bytes)?;
        }
        emu.set_reg(RegisterARM64::FPCR, ctx.fpcr)?;
        emu.set_reg(RegisterARM64::FPSR, ctx.fpsr)?;
        println!(
            "[+] replay-smoke: restored context pc=0x{:x} sp=0x{:x} tpidr_el0=0x{:x} fpcr=0x{:x} fpsr=0x{:x}",
            ctx.pc, ctx.sp, ctx.tpidr_el0, ctx.fpcr, ctx.fpsr
        );
    } else {
        emu.setup_stack(0x7000_0000_0000, 0x100000)?;
        emu.set_reg(RegisterARM64::PC, entry)?;
        emu.set_reg(RegisterARM64::LR, 0x4141_4141_4141_4141)?;
    }

    for region in load_dynamic_exec_regions(&trace_path)? {
        emu.map_memory(
            region.start_addr,
            (region.end_addr - region.start_addr) as usize,
            prot_from_u32(region.perm),
        )?;
        emu.mem_write(region.start_addr, &region.data)?;
    }

    emu.setup_mem_replay(replay, history.clone())?;
    emu.setup_mem_write_tracking(history)?;
    emu.setup_external_returns_handler(ext_returns, Some(inst_trace.clone()))?;
    emu.setup_instruction_trace(inst_trace)?;

    for step in 0..instruction_count {
        let before = emu.get_reg(RegisterARM64::PC)?;
        let after = emu.step()?;
        let step_num = step + 1;
        if step_num <= 20 || step_num == instruction_count || step_num % 1000 == 0 {
            println!("[+] step {}: 0x{:x} -> 0x{:x}", step_num, before, after);
        }
        if before == after {
            println!("[!] PC stuck at 0x{:x}, aborting", before);
            break;
        }
    }

    let final_pc = emu.get_reg(RegisterARM64::PC)?;
    let x0 = emu.get_reg(RegisterARM64::X0)?;
    println!(
        "[+] replay-smoke complete: final_pc=0x{:x} x0=0x{:x}",
        final_pc, x0
    );
    Ok(())
}
