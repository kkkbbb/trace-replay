use anyhow::{anyhow, Result};
use bytes::BytesMut;
use clap::Parser;
use prost::Message;
use replay::{
    load_dynamic_exec_regions, load_trace_bundle_metadata, load_trace_context, proto::*, DynamicExecRegion, Emulator,
    ExternalReturnsReplay, InstructionReplay, MemAccessHistory, MemReplay, Prot, TraceBundleMetadata,
};
use std::cell::RefCell;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use unicorn_engine::RegisterARM64;

/// ARM64 emulator server for trace replay
#[derive(Parser, Debug, Clone)]
#[command(name = "emu-server")]
#[command(about = "ARM64 emulator server with trace replay support")]
struct Args {
    /// Server listen address
    #[arg(short, long, default_value = "127.0.0.1:9999")]
    listen: String,

    /// Path to SO file to load at startup
    #[arg(long)]
    so: Option<String>,

    /// Base address for SO loading (hex, e.g., 0x10000)
    #[arg(long, value_parser = parse_hex)]
    base: Option<u64>,

    /// Path to trace file to load at startup
    #[arg(long)]
    trace: Option<String>,

    /// Stack base address (hex, e.g., 0x7fff0000)
    #[arg(long, value_parser = parse_hex)]
    stack_base: Option<u64>,

    /// Stack size in bytes (default: 0x10000)
    #[arg(long, value_parser = parse_hex, default_value = "0x100000")]
    stack_size: u64,

    #[arg(long, value_parser = parse_hex)]
    entry: Option<u64>,

    /// Function arguments (ARM64 ABI: first 8 in X0-X7, rest on stack)
    /// Can be specified multiple times in order: --arg 0x1234 --arg 0x5678
    #[arg(long = "arg", value_parser = parse_hex)]
    args: Vec<u64>,

    /// Value for TPIDR_EL0 register (thread-local storage pointer)
    #[arg(long, value_parser = parse_hex)]
    tls_reg: Option<u64>,
}

fn parse_hex(s: &str) -> Result<u64, String> {
    let s = s.trim_start_matches("0x").trim_start_matches("0X");
    u64::from_str_radix(s, 16).map_err(|e| format!("Invalid hex: {}", e))
}

fn reg_from_id(id: u32) -> Result<RegisterARM64> {
    Ok(match id {
        0..=28 => unsafe { std::mem::transmute::<u32, RegisterARM64>(id + 199) },
        29 => RegisterARM64::FP,
        30 => RegisterARM64::LR,
        31 => RegisterARM64::SP,
        32 => RegisterARM64::PC,
        _ => return Err(anyhow!("Invalid register id: {}", id)),
    })
}

fn normalize_tbi_addr(addr: u64) -> u64 {
    addr & 0x00ff_ffff_ffff_ffff
}

fn q_reg_from_index(index: usize) -> Result<RegisterARM64> {
    Ok(unsafe { std::mem::transmute::<u32, RegisterARM64>(index as u32 + RegisterARM64::Q0 as u32) })
}

fn restore_trace_context(emu: &mut Emulator<'static>, ctx: &replay::TraceContext) -> Result<()> {
    for (idx, value) in ctx.x.iter().copied().enumerate().take(31) {
        let value = if idx == 29 { normalize_tbi_addr(value) } else { value };
        emu.set_reg(reg_from_id(idx as u32)?, value)?;
    }
    emu.set_reg(RegisterARM64::SP, normalize_tbi_addr(ctx.sp))?;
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
        emu.inner_mut().reg_write_long(q_reg_from_index(i)?, &bytes)?;
    }
    emu.set_reg(RegisterARM64::FPCR, ctx.fpcr)?;
    emu.set_reg(RegisterARM64::FPSR, ctx.fpsr)?;
    Ok(())
}

fn resolve_module_path(trace_path: &str, meta: &TraceBundleMetadata) -> Result<String> {
    let candidate = PathBuf::from(&meta.module_path);
    if candidate.exists() {
        return Ok(candidate.to_string_lossy().into_owned());
    }

    let module_name = Path::new(&meta.module_path)
        .file_name()
        .ok_or_else(|| anyhow!("invalid module_path in trace metadata: {}", meta.module_path))?;

    let bundle_dir = Path::new(trace_path)
        .parent()
        .ok_or_else(|| anyhow!("trace path has no parent: {}", trace_path))?;
    let sibling = bundle_dir.join(module_name);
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

struct Server {
    emu: Option<Emulator<'static>>,
    replay: Option<Rc<RefCell<MemReplay>>>,
    ext_returns: Option<Rc<RefCell<ExternalReturnsReplay>>>,
    instruction_trace: Option<Rc<RefCell<InstructionReplay>>>,
    mem_history: Option<Rc<RefCell<MemAccessHistory>>>,
    dynamic_regions: Vec<DynamicExecRegion>,
    // State tracking
    so_base: u64,
    so_loaded: bool,
    trace_loaded: bool,
    stack_setup: bool,
    ext_returns_loaded: bool,
    instruction_trace_loaded: bool,
    // Startup args for reset
    startup_args: Option<Args>,
}

impl Server {
    fn with_args(args: Args) -> Self {
        Self {
            emu: None,
            replay: None,
            ext_returns: None,
            instruction_trace: None,
            mem_history: None,
            dynamic_regions: Vec::new(),
            so_base: 0,
            so_loaded: false,
            trace_loaded: false,
            stack_setup: false,
            ext_returns_loaded: false,
            instruction_trace_loaded: false,
            startup_args: Some(args),
        }
    }

    fn ensure_emu(&mut self) -> Result<&mut Emulator<'static>> {
        if self.emu.is_none() {
            self.emu = Some(Emulator::new_arm64()?);
        }
        self.emu.as_mut().ok_or_else(|| anyhow!("No emulator"))
    }

    fn apply_startup_config(&mut self) -> Result<()> {
        let args = match &self.startup_args {
            Some(args) => args.clone(),
            None => return Ok(()),
        };

        // Load SO if specified
        if let Some(ref so_path) = args.so {
            let base = args.base.unwrap_or(0);
            println!("[*] Loading SO: {} at 0x{:X}", so_path, base);
            let req = Request {
                cmd: Command::LoadSo as i32,
                load_so: Some(LoadSoRequest {
                    path: so_path.clone(),
                    base_addr: base,
                }),
                ..Default::default()
            };
            let resp = self.handle_request(req);
            if !resp.success {
                return Err(anyhow!("LoadSo failed: {}", resp.error));
            }
            println!("[+] SO loaded successfully");
        }

        // Setup stack if specified
        if let Some(stack_base) = args.stack_base {
            println!(
                "[*] Setting up stack: base=0x{:X} size=0x{:X}",
                stack_base, args.stack_size
            );
            let req = Request {
                cmd: Command::SetupStack as i32,
                setup_stack: Some(SetupStackRequest {
                    stack_base,
                    stack_size: args.stack_size,
                }),
                ..Default::default()
            };
            let resp = self.handle_request(req);
            if !resp.success {
                return Err(anyhow!("SetupStack failed: {}", resp.error));
            }
            println!("[+] Stack setup complete");
        }

        // Load trace if specified
        if let Some(ref trace_path) = args.trace {
            println!("[*] Loading trace: {}", trace_path);
            let req = Request {
                cmd: Command::LoadTrace as i32,
                load_trace: Some(LoadTraceRequest {
                    path: trace_path.clone(),
                }),
                ..Default::default()
            };
            let resp = self.handle_request(req);
            if !resp.success {
                return Err(anyhow!("LoadTrace failed: {}", resp.error));
            }
            println!("[+] Trace loaded successfully");
        }

        // Set entry point if specified
        if let Some(entry) = args.entry {
            println!("[*] Setting entry: 0x{:X}", self.so_base + entry);
            let req = Request {
                cmd: Command::WriteReg as i32,
                write_reg: Some(WriteRegRequest {
                    reg_id: 32,
                    value: self.so_base + entry,
                }), // 32 = PC
                ..Default::default()
            };
            let resp = self.handle_request(req);
            if !resp.success {
                return Err(anyhow!("WriteReg(PC) failed: {}", resp.error));
            }
            println!("[+] Entry point set");
        }

        // Set TPIDR_EL0 (thread-local storage register) if specified
        if let Some(tls_value) = args.tls_reg {
            println!("[*] Setting TPIDR_EL0: 0x{:X}", tls_value);
            let emu = self.ensure_emu()?;
            emu.set_reg(RegisterARM64::TPIDR_EL0, tls_value)?;
            println!("[+] TPIDR_EL0 = 0x{:X}", tls_value);
        }

        // Set function arguments (ARM64 ABI)
        if !args.args.is_empty() {
            println!("[*] Setting {} function arguments", args.args.len());

            // First 8 arguments go to X0-X7
            for (i, &value) in args.args.iter().take(8).enumerate() {
                let req = Request {
                    cmd: Command::WriteReg as i32,
                    write_reg: Some(WriteRegRequest {
                        reg_id: i as u32,
                        value,
                    }),
                    ..Default::default()
                };
                let resp = self.handle_request(req);
                if !resp.success {
                    return Err(anyhow!("WriteReg(X{}) failed: {}", i, resp.error));
                }
                println!("[+] X{} = 0x{:X}", i, value);
            }

            // Arguments beyond 8 go on stack
            if args.args.len() > 8 {
                let stack_args = &args.args[8..];
                let stack_space = (stack_args.len() * 8) as u64;
                // Align to 16 bytes (ARM64 ABI requirement)
                let aligned_space = (stack_space + 15) & !15;

                // Read current SP
                let req = Request {
                    cmd: Command::ReadReg as i32,
                    read_reg: Some(ReadRegRequest { reg_id: 31 }), // SP
                    ..Default::default()
                };
                let resp = self.handle_request(req);
                if !resp.success {
                    return Err(anyhow!("ReadReg(SP) failed: {}", resp.error));
                }
                let current_sp = resp.read_reg.unwrap().value;

                // Move SP down
                let new_sp = current_sp - aligned_space;
                let req = Request {
                    cmd: Command::WriteReg as i32,
                    write_reg: Some(WriteRegRequest {
                        reg_id: 31,
                        value: new_sp,
                    }),
                    ..Default::default()
                };
                let resp = self.handle_request(req);
                if !resp.success {
                    return Err(anyhow!("WriteReg(SP) failed: {}", resp.error));
                }
                println!(
                    "[+] SP adjusted: 0x{:X} -> 0x{:X} (reserved {} bytes)",
                    current_sp, new_sp, aligned_space
                );

                // Write stack arguments
                for (i, &value) in stack_args.iter().enumerate() {
                    let addr = new_sp + (i * 8) as u64;
                    let req = Request {
                        cmd: Command::WriteMem as i32,
                        write_mem: Some(WriteMemRequest {
                            addr,
                            data: value.to_le_bytes().to_vec(),
                        }),
                        ..Default::default()
                    };
                    let resp = self.handle_request(req);
                    if !resp.success {
                        return Err(anyhow!("WriteMem(arg{}) failed: {}", i + 8, resp.error));
                    }
                    println!("[+] [SP+0x{:X}] = 0x{:X} (arg{})", i * 8, value, i + 8);
                }
            }
            println!("[+] Function arguments set");
        }

        Ok(())
    }

    fn handle_request(&mut self, req: Request) -> Response {
        let result = self.process_request(req);
        match result {
            Ok(resp) => resp,
            Err(e) => Response {
                success: false,
                error: e.to_string(),
                read_reg: None,
                read_mem: None,
                step: None,
                mem_maps: None,
                get_info: None,
                get_trace_position: None,
                get_upcoming_instructions: None,
                run_to: None,
                query_read_history: None,
                query_write_history: None,
                get_dynamic_regions: None,
            },
        }
    }

    fn process_request(&mut self, req: Request) -> Result<Response> {
        let cmd = Command::from_i32(req.cmd).ok_or_else(|| anyhow!("Invalid command"))?;

        match cmd {
            Command::LoadSo => {
                let r = req.load_so.ok_or_else(|| anyhow!("Missing load_so"))?;
                let emu = self.ensure_emu()?;
                emu.load_so(&r.path, r.base_addr)?;
                self.so_base = r.base_addr;
                self.so_loaded = true;
                Ok(Response {
                    success: true,
                    error: String::new(),
                    read_reg: None,
                    read_mem: None,
                    step: None,
                    mem_maps: None,
                    get_info: None,
                    get_trace_position: None,
                    get_upcoming_instructions: None,
                    run_to: None,
                    query_read_history: None,
                    query_write_history: None,
                    get_dynamic_regions: None,
                })
            }
            Command::SetupStack => {
                let r = req.setup_stack.ok_or_else(|| anyhow!("Missing setup_stack"))?;
                let emu = self.ensure_emu()?;
                emu.setup_stack(r.stack_base, r.stack_size)?;
                self.stack_setup = true;
                Ok(Response {
                    success: true,
                    error: String::new(),
                    read_reg: None,
                    read_mem: None,
                    step: None,
                    mem_maps: None,
                    get_info: None,
                    get_trace_position: None,
                    get_upcoming_instructions: None,
                    run_to: None,
                    query_read_history: None,
                    query_write_history: None,
                    get_dynamic_regions: None,
                })
            }
            Command::Emulate => {
                let r = req.emulate.ok_or_else(|| anyhow!("Missing emulate"))?;
                let emu = self.ensure_emu()?;
                emu.emulate(r.entry, r.end, r.timeout, r.count as usize)?;
                Ok(Response {
                    success: true,
                    error: String::new(),
                    read_reg: None,
                    read_mem: None,
                    step: None,
                    mem_maps: None,
                    get_info: None,
                    get_trace_position: None,
                    get_upcoming_instructions: None,
                    run_to: None,
                    query_read_history: None,
                    query_write_history: None,
                    get_dynamic_regions: None,
                })
            }
            Command::ReadReg => {
                let r = req.read_reg.ok_or_else(|| anyhow!("Missing read_reg"))?;
                let emu = self.ensure_emu()?;
                let reg = reg_from_id(r.reg_id)?;
                let value = emu.get_reg(reg)?;
                Ok(Response {
                    success: true,
                    error: String::new(),
                    read_reg: Some(ReadRegResponse { value }),
                    read_mem: None,
                    step: None,
                    mem_maps: None,
                    get_info: None,
                    get_trace_position: None,
                    get_upcoming_instructions: None,
                    run_to: None,
                    query_read_history: None,
                    query_write_history: None,
                    get_dynamic_regions: None,
                })
            }
            Command::WriteReg => {
                let r = req.write_reg.ok_or_else(|| anyhow!("Missing write_reg"))?;
                let emu = self.ensure_emu()?;
                let reg = reg_from_id(r.reg_id)?;
                emu.set_reg(reg, r.value)?;
                Ok(Response {
                    success: true,
                    error: String::new(),
                    read_reg: None,
                    read_mem: None,
                    step: None,
                    mem_maps: None,
                    get_info: None,
                    get_trace_position: None,
                    get_upcoming_instructions: None,
                    run_to: None,
                    query_read_history: None,
                    query_write_history: None,
                    get_dynamic_regions: None,
                })
            }
            Command::ReadMem => {
                let r = req.read_mem.ok_or_else(|| anyhow!("Missing read_mem"))?;
                let emu = self.ensure_emu()?;
                // println!("[+]read mem:{:x}",r.addr);
                let data = emu.mem_read(r.addr, r.size as usize)?;
                Ok(Response {
                    success: true,
                    error: String::new(),
                    read_reg: None,
                    read_mem: Some(ReadMemResponse { data }),
                    step: None,
                    mem_maps: None,
                    get_info: None,
                    get_trace_position: None,
                    get_upcoming_instructions: None,
                    run_to: None,
                    query_read_history: None,
                    query_write_history: None,
                    get_dynamic_regions: None,
                })
            }
            Command::WriteMem => {
                let r = req.write_mem.ok_or_else(|| anyhow!("Missing write_mem"))?;
                let emu = self.ensure_emu()?;
                emu.mem_write(r.addr, &r.data)?;
                Ok(Response {
                    success: true,
                    error: String::new(),
                    read_reg: None,
                    read_mem: None,
                    step: None,
                    mem_maps: None,
                    get_info: None,
                    get_trace_position: None,
                    get_upcoming_instructions: None,
                    run_to: None,
                    query_read_history: None,
                    query_write_history: None,
                    get_dynamic_regions: None,
                })
            }
            Command::MapMem => {
                let r = req.map_mem.ok_or_else(|| anyhow!("Missing map_mem"))?;
                let emu = self.ensure_emu()?;
                emu.map_memory(r.addr, r.size as usize, prot_from_u32(r.perm))?;
                Ok(Response {
                    success: true,
                    error: String::new(),
                    read_reg: None,
                    read_mem: None,
                    step: None,
                    mem_maps: None,
                    get_info: None,
                    get_trace_position: None,
                    get_upcoming_instructions: None,
                    run_to: None,
                    query_read_history: None,
                    query_write_history: None,
                    get_dynamic_regions: None,
                })
            }
            Command::Step => {
                let _r = req.step.ok_or_else(|| anyhow!("Missing step"))?;
                let emu = self.ensure_emu()?;
                // Note: Instruction trace validation is handled by code hook
                let new_pc = emu.step()?;
                Ok(Response {
                    success: true,
                    error: String::new(),
                    read_reg: None,
                    read_mem: None,
                    step: Some(StepResponse { pc: new_pc }),
                    mem_maps: None,
                    get_info: None,
                    get_trace_position: None,
                    get_upcoming_instructions: None,
                    run_to: None,
                    query_read_history: None,
                    query_write_history: None,
                    get_dynamic_regions: None,
                })
            }
            Command::LoadTrace => {
                let r = req.load_trace.ok_or_else(|| anyhow!("Missing load_trace"))?;
                let trace_metadata = load_trace_bundle_metadata(&r.path)?;
                let dynamic_exec_regions = load_dynamic_exec_regions(&r.path)?;
                let trace_context = load_trace_context(&r.path)?;
                let replay = MemReplay::from_file(&r.path)?;
                let replay = Rc::new(RefCell::new(replay));
                self.replay = Some(replay.clone());

                let ext_returns = ExternalReturnsReplay::from_file(&r.path)?;
                let ext_returns = Rc::new(RefCell::new(ext_returns));
                self.ext_returns = Some(ext_returns.clone());

                let inst_trace = InstructionReplay::from_file(&r.path)?;
                let inst_trace = Rc::new(RefCell::new(inst_trace));
                self.instruction_trace = Some(inst_trace.clone());

                // 创建内存访问历史记录
                let history = Rc::new(RefCell::new(MemAccessHistory::new()));
                self.mem_history = Some(history.clone());

                let autoload = if !self.so_loaded {
                    trace_metadata
                        .as_ref()
                        .map(|meta| resolve_module_path(&r.path, meta).map(|path| (path, meta.module_base)))
                        .transpose()?
                } else {
                    None
                };

                if let Some((module_path, module_base)) = &autoload {
                    let emu = self.ensure_emu()?;
                    emu.load_so(module_path, *module_base)?;
                    self.so_base = *module_base;
                    self.so_loaded = true;
                    println!(
                        "[+] Auto-loaded SO from trace metadata: {} @ 0x{:X}",
                        module_path, module_base
                    );
                }

                self.dynamic_regions = dynamic_exec_regions;
                self.ensure_emu()?;

                let emu = self.emu.as_mut().unwrap();
                if let Some(ctx) = trace_context {
                    restore_trace_context(emu, &ctx)?;
                    println!(
                        "[+] Restored trace context: pc=0x{:X} sp=0x{:X} tpidr_el0=0x{:X}",
                        ctx.pc, ctx.sp, ctx.tpidr_el0
                    );
                }
                for region in &self.dynamic_regions {
                    emu.map_memory(
                        region.start_addr,
                        (region.end_addr - region.start_addr) as usize,
                        prot_from_u32(region.perm),
                    )?;
                    emu.mem_write(region.start_addr, &region.data)?;
                    println!(
                        "[+] Loaded dynamic exec region: 0x{:X}-0x{:X} perm={} path={}",
                        region.start_addr,
                        region.end_addr,
                        region.perm,
                        if region.path.is_empty() { "<anon>" } else { &region.path }
                    );
                }
                emu.setup_mem_replay(replay, history.clone())?;
                emu.setup_mem_write_tracking(history)?;
                emu.setup_external_returns_handler(ext_returns, Some(inst_trace.clone()))?;
                emu.setup_instruction_trace(inst_trace)?;

                self.trace_loaded = true;
                self.ext_returns_loaded = true;
                self.instruction_trace_loaded = true;
                Ok(Response {
                    success: true,
                    error: String::new(),
                    read_reg: None,
                    read_mem: None,
                    step: None,
                    mem_maps: None,
                    get_info: None,
                    get_trace_position: None,
                    get_upcoming_instructions: None,
                    run_to: None,
                    query_read_history: None,
                    query_write_history: None,
                    get_dynamic_regions: None,
                })
            }
            Command::MemMaps => {
                let emu = self.ensure_emu()?;
                let regions = emu.mem_regions()?;
                println!("[+] MemMaps: {} regions", regions.len());
                for (begin, end, perm) in &regions {
                    println!("    0x{:X} - 0x{:X} perm={}", begin, end, perm);
                }
                let regions: Vec<MemRegion> = regions
                    .into_iter()
                    .map(|(begin, end, perm)| MemRegion { begin, end, perm })
                    .collect();
                Ok(Response {
                    success: true,
                    error: String::new(),
                    read_reg: None,
                    read_mem: None,
                    step: None,
                    mem_maps: Some(MemMapsResponse { regions }),
                    get_info: None,
                    get_trace_position: None,
                    get_upcoming_instructions: None,
                    run_to: None,
                    query_read_history: None,
                    query_write_history: None,
                    get_dynamic_regions: None,
                })
            }
            Command::GetInfo => Ok(Response {
                success: true,
                error: String::new(),
                read_reg: None,
                read_mem: None,
                step: None,
                mem_maps: None,
                get_info: Some(GetInfoResponse {
                    so_base: self.so_base,
                    so_loaded: self.so_loaded,
                    trace_loaded: self.trace_loaded,
                    stack_setup: self.stack_setup,
                    inst_trace_loaded: self.instruction_trace_loaded,
                }),
                get_trace_position: None,
                get_upcoming_instructions: None,
                run_to: None,
                query_read_history: None,
                query_write_history: None,
                get_dynamic_regions: None,
            }),
            Command::EnableAutoMap => {
                let emu = self.ensure_emu()?;
                emu.setup_unmapped_write_handler()?;
                Ok(Response {
                    success: true,
                    error: String::new(),
                    read_reg: None,
                    read_mem: None,
                    step: None,
                    mem_maps: None,
                    get_info: None,
                    get_trace_position: None,
                    get_upcoming_instructions: None,
                    run_to: None,
                    query_read_history: None,
                    query_write_history: None,
                    get_dynamic_regions: None,
                })
            }
            Command::LoadExternalReturns => Err(anyhow!(
                "LoadExternalReturns is obsolete; use LoadTrace with trace_bundle.pb"
            )),
            Command::Reset => {
                // Reset emulator state
                let emu = self.ensure_emu()?;
                emu.reset()?;
                // Reset server state
                self.replay = None;
                self.ext_returns = None;
                self.instruction_trace = None;
                self.mem_history = None;
                self.dynamic_regions.clear();
                self.so_base = 0;
                self.so_loaded = false;
                self.trace_loaded = false;
                self.stack_setup = false;
                self.ext_returns_loaded = false;
                self.instruction_trace_loaded = false;
                println!("[+] Emulator reset, reapplying startup config...");
                // Reapply startup configuration
                self.apply_startup_config()?;
                println!("[+] Server reset complete");
                Ok(Response {
                    success: true,
                    error: String::new(),
                    read_reg: None,
                    read_mem: None,
                    step: None,
                    mem_maps: None,
                    get_info: None,
                    get_trace_position: None,
                    get_upcoming_instructions: None,
                    run_to: None,
                    query_read_history: None,
                    query_write_history: None,
                    get_dynamic_regions: None,
                })
            }
            Command::LoadInstructionTrace => Err(anyhow!(
                "LoadInstructionTrace is obsolete; use LoadTrace with trace_bundle.pb"
            )),
            Command::GetTracePosition => {
                // First get the current PC from emulator
                let emu = self.ensure_emu()?;
                let current_pc = emu.get_reg(RegisterARM64::PC)?;

                // Then access instruction trace
                let inst_trace = self
                    .instruction_trace
                    .as_ref()
                    .ok_or_else(|| anyhow!("No instruction trace loaded"))?;
                let mut trace = inst_trace.borrow_mut();
                let position = trace.position() as u64;
                let expected_pc = trace.peek()?.unwrap_or(0);
                let matched = expected_pc == current_pc;

                Ok(Response {
                    success: true,
                    error: String::new(),
                    read_reg: None,
                    read_mem: None,
                    step: None,
                    mem_maps: None,
                    get_info: None,
                    get_trace_position: Some(GetTracePositionResponse {
                        position,
                        expected_pc,
                        current_pc,
                        matched,
                    }),
                    get_upcoming_instructions: None,
                    run_to: None,
                    query_read_history: None,
                    query_write_history: None,
                    get_dynamic_regions: None,
                })
            }
            Command::GetUpcomingInstructions => {
                let r = req
                    .get_upcoming_instructions
                    .ok_or_else(|| anyhow!("Missing get_upcoming_instructions"))?;
                let count = if r.count == 0 { 5 } else { r.count as usize };

                let inst_trace = self
                    .instruction_trace
                    .as_ref()
                    .ok_or_else(|| anyhow!("No instruction trace loaded"))?;

                let mut trace = inst_trace.borrow_mut();
                let addresses = trace.peek_n(count)?;

                Ok(Response {
                    success: true,
                    error: String::new(),
                    read_reg: None,
                    read_mem: None,
                    step: None,
                    mem_maps: None,
                    get_info: None,
                    get_trace_position: None,
                    get_upcoming_instructions: Some(GetUpcomingInstructionsResponse { addresses }),
                    run_to: None,
                    query_read_history: None,
                    query_write_history: None,
                    get_dynamic_regions: None,
                })
            }
            Command::RunTo => {
                let r = req.run_to.ok_or_else(|| anyhow!("Missing run_to"))?;
                let emu = self.ensure_emu()?;
                let target = r.target_addr;
                let max_steps = r.max_steps as usize;

                let start_pc = emu.get_reg(RegisterARM64::PC)?;
                println!("[*] RunTo: 0x{:X} -> 0x{:X}, max_steps={}", start_pc, target, max_steps);

                let (final_pc, steps, error_msg) = match emu.emulate_to(target, max_steps) {
                    Ok((pc, s)) => (pc, s, String::new()),
                    Err(e) => {
                        let pc = emu.get_reg(RegisterARM64::PC).unwrap_or(start_pc);
                        (pc, 0, e.to_string())
                    }
                };

                let reached = final_pc == target;
                if reached {
                    println!("[+] RunTo reached target 0x{:X} after {} times", target, steps);
                } else if error_msg.is_empty() {
                    println!("[*] RunTo stopped at 0x{:X} after {} times", final_pc, steps);
                } else {
                    println!("[-] RunTo error: {}", error_msg);
                }

                Ok(Response {
                    success: error_msg.is_empty(),
                    error: error_msg,
                    read_reg: None,
                    read_mem: None,
                    step: None,
                    mem_maps: None,
                    get_info: None,
                    get_trace_position: None,
                    get_upcoming_instructions: None,
                    run_to: Some(RunToResponse {
                        final_pc,
                        steps_executed: steps,
                        reached_target: reached,
                    }),
                    query_read_history: None,
                    query_write_history: None,
                    get_dynamic_regions: None,
                })
            }
            Command::QueryReadHistory => {
                let r = req
                    .query_read_history
                    .ok_or_else(|| anyhow!("Missing query_read_history"))?;
                let history = self
                    .mem_history
                    .as_ref()
                    .ok_or_else(|| anyhow!("No memory history available - load trace first"))?;

                let records: Vec<MemAccessRecordProto> = history
                    .borrow()
                    .query_reads(r.addr)
                    .into_iter()
                    .map(|r| MemAccessRecordProto {
                        pc: r.pc,
                        addr: r.addr,
                        value: r.value,
                        size: r.size,
                    })
                    .collect();

                println!(
                    "[+] QueryReadHistory: addr=0x{:X}, found {} records",
                    r.addr,
                    records.len()
                );
                Ok(Response {
                    success: true,
                    error: String::new(),
                    read_reg: None,
                    read_mem: None,
                    step: None,
                    mem_maps: None,
                    get_info: None,
                    get_trace_position: None,
                    get_upcoming_instructions: None,
                    run_to: None,
                    query_read_history: Some(QueryReadHistoryResponse { records }),
                    query_write_history: None,
                    get_dynamic_regions: None,
                })
            }
            Command::QueryWriteHistory => {
                let r = req
                    .query_write_history
                    .ok_or_else(|| anyhow!("Missing query_write_history"))?;
                let history = self
                    .mem_history
                    .as_ref()
                    .ok_or_else(|| anyhow!("No memory history available - load trace first"))?;

                let records: Vec<MemAccessRecordProto> = history
                    .borrow()
                    .query_writes(r.addr)
                    .into_iter()
                    .map(|r| MemAccessRecordProto {
                        pc: r.pc,
                        addr: r.addr,
                        value: r.value,
                        size: r.size,
                    })
                    .collect();

                println!(
                    "[+] QueryWriteHistory: addr=0x{:X}, found {} records",
                    r.addr,
                    records.len()
                );
                Ok(Response {
                    success: true,
                    error: String::new(),
                    read_reg: None,
                    read_mem: None,
                    step: None,
                    mem_maps: None,
                    get_info: None,
                    get_trace_position: None,
                    get_upcoming_instructions: None,
                    run_to: None,
                    query_read_history: None,
                    query_write_history: Some(QueryWriteHistoryResponse { records }),
                    get_dynamic_regions: None,
                })
            }
            Command::GetDynamicRegions => {
                let regions: Vec<DynamicExecRegionProto> = self
                    .dynamic_regions
                    .iter()
                    .map(|r| DynamicExecRegionProto {
                        start_addr: r.start_addr,
                        end_addr: r.end_addr,
                        perm: r.perm,
                        path: r.path.clone(),
                        data: r.data.clone(),
                    })
                    .collect();

                println!("[+] GetDynamicRegions: {} regions", regions.len());
                Ok(Response {
                    success: true,
                    error: String::new(),
                    read_reg: None,
                    read_mem: None,
                    step: None,
                    mem_maps: None,
                    get_info: None,
                    get_trace_position: None,
                    get_upcoming_instructions: None,
                    run_to: None,
                    query_read_history: None,
                    query_write_history: None,
                    get_dynamic_regions: Some(GetDynamicRegionsResponse { regions }),
                })
            }
        }
    }

    fn handle_client(&mut self, mut stream: TcpStream) -> Result<()> {
        let mut len_buf = [0u8; 4];
        loop {
            if stream.read_exact(&mut len_buf).is_err() {
                break;
            }
            let len = u32::from_le_bytes(len_buf) as usize;

            let mut data = vec![0u8; len];
            stream.read_exact(&mut data)?;

            let req = Request::decode(&data[..])?;
            let resp = self.handle_request(req);

            let mut out = BytesMut::new();
            resp.encode(&mut out)?;

            let resp_len = (out.len() as u32).to_le_bytes();
            stream.write_all(&resp_len)?;
            stream.write_all(&out)?;
            stream.flush()?;
        }
        Ok(())
    }
}

fn main() -> Result<()> {
    let args = Args::parse();

    let listener = TcpListener::bind(&args.listen)?;
    println!("[*] Server listening on {}", args.listen);

    for stream in listener.incoming() {
        match stream {
            Ok(s) => {
                println!("[+] Client connected: {:?}", s.peer_addr());
                let mut server = Server::with_args(args.clone());

                // Apply startup configuration
                if let Err(e) = server.apply_startup_config() {
                    eprintln!("[-] Startup config error: {}", e);
                    continue;
                }

                if let Err(e) = server.handle_client(s) {
                    eprintln!("[-] Client error: {}", e);
                }
                println!("[*] Client disconnected");
            }
            Err(e) => eprintln!("[-] Accept error: {}", e),
        }
    }
    Ok(())
}
