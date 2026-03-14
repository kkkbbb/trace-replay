use crate::proto::{ExternalReturn, MemAccess};
use anyhow::Result;
use prost::{Message, Oneof};
use std::collections::HashMap;
use std::fs::File;
use std::io::{BufReader, Read};

pub const TRACE_BUNDLE_MAGIC: &[u8; 4] = b"TRB1";

fn normalize_tbi_addr(addr: u64) -> u64 {
    addr & 0x00ff_ffff_ffff_ffff
}

#[derive(Clone, PartialEq, Message)]
struct TraceBundleEvent {
    #[prost(oneof = "TraceBundleEventKind", tags = "1, 2, 3, 4, 5, 6")]
    kind: Option<TraceBundleEventKind>,
}

#[derive(Clone, PartialEq, Oneof)]
enum TraceBundleEventKind {
    #[prost(uint64, tag = "1")]
    InstructionAddr(u64),
    #[prost(message, tag = "2")]
    MemAccess(MemAccess),
    #[prost(message, tag = "3")]
    ExternalReturn(ExternalReturn),
    #[prost(message, tag = "4")]
    DynamicExecChunk(DynamicExecChunk),
    #[prost(message, tag = "5")]
    TraceContext(TraceContext),
    #[prost(message, tag = "6")]
    TraceBundleMetadata(TraceBundleMetadata),
}

#[derive(Clone, PartialEq, Message)]
struct DynamicExecChunk {
    #[prost(uint64, tag = "1")]
    start_addr: u64,
    #[prost(uint64, tag = "2")]
    end_addr: u64,
    #[prost(uint32, tag = "3")]
    perm: u32,
    #[prost(string, tag = "4")]
    path: String,
    #[prost(uint64, tag = "5")]
    chunk_offset: u64,
    #[prost(bytes, tag = "6")]
    data: Vec<u8>,
}

#[derive(Clone, PartialEq, Message)]
pub struct TraceContext {
    #[prost(uint64, repeated, tag = "1")]
    pub x: Vec<u64>,
    #[prost(uint64, tag = "2")]
    pub sp: u64,
    #[prost(uint64, tag = "3")]
    pub pc: u64,
    #[prost(uint64, tag = "4")]
    pub nzcv: u64,
    #[prost(uint64, tag = "5")]
    pub tpidr_el0: u64,
    #[prost(uint64, repeated, tag = "6")]
    pub q: Vec<u64>,
    #[prost(uint64, tag = "7")]
    pub fpcr: u64,
    #[prost(uint64, tag = "8")]
    pub fpsr: u64,
}

#[derive(Clone, PartialEq, Message)]
pub struct TraceBundleMetadata {
    #[prost(string, tag = "1")]
    pub module_path: String,
    #[prost(uint64, tag = "2")]
    pub module_base: u64,
}

#[derive(Clone, Debug)]
pub struct DynamicExecRegion {
    pub start_addr: u64,
    pub end_addr: u64,
    pub perm: u32,
    pub path: String,
    pub data: Vec<u8>,
}

struct BundleReader {
    reader: BufReader<File>,
}

impl BundleReader {
    fn open(path: &str) -> Result<Self> {
        let file = File::open(path)?;
        let mut reader = BufReader::new(file);
        let mut magic = [0u8; 4];
        reader.read_exact(&mut magic)?;
        if &magic != TRACE_BUNDLE_MAGIC {
            return Err(anyhow::anyhow!(
                "invalid trace bundle magic for {}: expected {:?}",
                path,
                TRACE_BUNDLE_MAGIC
            ));
        }
        Ok(Self { reader })
    }

    fn read_varint(&mut self) -> Result<Option<u64>> {
        let mut value: u64 = 0;
        let mut shift = 0;
        loop {
            let mut byte = [0u8; 1];
            if self.reader.read_exact(&mut byte).is_err() {
                if shift == 0 {
                    return Ok(None);
                }
                return Err(anyhow::anyhow!("Unexpected EOF in bundle varint"));
            }
            value |= ((byte[0] & 0x7F) as u64) << shift;
            if byte[0] & 0x80 == 0 {
                return Ok(Some(value));
            }
            shift += 7;
            if shift >= 64 {
                return Err(anyhow::anyhow!("Bundle varint too long"));
            }
        }
    }

    fn read_next_event(&mut self) -> Result<Option<TraceBundleEvent>> {
        let len = match self.read_varint()? {
            Some(len) => len as usize,
            None => return Ok(None),
        };

        let mut data = vec![0u8; len];
        self.reader.read_exact(&mut data)?;
        Ok(Some(TraceBundleEvent::decode(&data[..])?))
    }

    fn read_next_mem_access(&mut self) -> Result<Option<MemAccess>> {
        while let Some(event) = self.read_next_event()? {
            if let Some(TraceBundleEventKind::MemAccess(mut access)) = event.kind {
                access.access_addr = normalize_tbi_addr(access.access_addr);
                return Ok(Some(access));
            }
        }
        Ok(None)
    }

    fn read_next_instruction(&mut self) -> Result<Option<u64>> {
        while let Some(event) = self.read_next_event()? {
            if let Some(TraceBundleEventKind::InstructionAddr(addr)) = event.kind {
                return Ok(Some(addr));
            }
        }
        Ok(None)
    }

    fn read_trace_context(&mut self) -> Result<Option<TraceContext>> {
        while let Some(event) = self.read_next_event()? {
            if let Some(TraceBundleEventKind::TraceContext(ctx)) = event.kind {
                return Ok(Some(ctx));
            }
        }
        Ok(None)
    }

    fn read_trace_bundle_metadata(&mut self) -> Result<Option<TraceBundleMetadata>> {
        while let Some(event) = self.read_next_event()? {
            if let Some(TraceBundleEventKind::TraceBundleMetadata(meta)) = event.kind {
                return Ok(Some(meta));
            }
        }
        Ok(None)
    }
}

pub fn load_dynamic_exec_regions(path: &str) -> Result<Vec<DynamicExecRegion>> {
    let mut reader = BundleReader::open(path)?;
    let mut regions: HashMap<(u64, u64), DynamicExecRegion> = HashMap::new();

    while let Some(event) = reader.read_next_event()? {
        let Some(TraceBundleEventKind::DynamicExecChunk(chunk)) = event.kind else {
            continue;
        };

        let key = (chunk.start_addr, chunk.end_addr);
        let region = regions.entry(key).or_insert_with(|| DynamicExecRegion {
            start_addr: chunk.start_addr,
            end_addr: chunk.end_addr,
            perm: chunk.perm,
            path: chunk.path.clone(),
            data: vec![0u8; (chunk.end_addr - chunk.start_addr) as usize],
        });

        let start = chunk.chunk_offset as usize;
        let end = start.saturating_add(chunk.data.len());
        if end > region.data.len() {
            return Err(anyhow::anyhow!(
                "dynamic exec chunk out of bounds: region {:#x}-{:#x}, chunk {}..{}",
                chunk.start_addr,
                chunk.end_addr,
                start,
                end
            ));
        }
        region.data[start..end].copy_from_slice(&chunk.data);
    }

    Ok(regions.into_values().collect())
}

pub fn load_trace_context(path: &str) -> Result<Option<TraceContext>> {
    let mut reader = BundleReader::open(path)?;
    reader.read_trace_context()
}

pub fn load_trace_bundle_metadata(path: &str) -> Result<Option<TraceBundleMetadata>> {
    let mut reader = BundleReader::open(path)?;
    reader.read_trace_bundle_metadata()
}

pub struct TraceReader {
    reader: BundleReader,
}

impl TraceReader {
    pub fn open(path: &str) -> Result<Self> {
        Ok(Self {
            reader: BundleReader::open(path)?,
        })
    }

    pub fn read_next(&mut self) -> Result<Option<MemAccess>> {
        self.reader.read_next_mem_access()
    }
}

pub struct MemReplay {
    reader: TraceReader,
    current: Option<MemAccess>,
}

impl MemReplay {
    pub fn from_file(path: &str) -> Result<Self> {
        let mut reader = TraceReader::open(path)?;
        let current = reader.read_next()?;
        Ok(Self { reader, current })
    }

    pub fn peek(&self) -> Option<&MemAccess> {
        self.current.as_ref()
    }

    pub fn consume(&mut self) -> Option<MemAccess> {
        let access = self.current.take()?;
        self.current = self.reader.read_next().ok().flatten();
        Some(access)
    }

    pub fn try_match(&mut self, pc: u64, addr: u64, size: u32) -> Option<MemAccess> {
        let access = self.peek()?;
        if access.inst_addr == pc
            && access.access_addr == normalize_tbi_addr(addr)
            && access.size == size
        {
            self.consume()
        } else {
            None
        }
    }
}

pub struct InstructionTraceReader {
    reader: BundleReader,
}

impl InstructionTraceReader {
    pub fn open(path: &str) -> Result<Self> {
        Ok(Self {
            reader: BundleReader::open(path)?,
        })
    }

    pub fn read_next(&mut self) -> Result<Option<u64>> {
        self.reader.read_next_instruction()
    }
}

pub struct InstructionReplay {
    reader: InstructionTraceReader,
    position: usize,
    buffer: Vec<u64>,
    eof: bool,
}

impl InstructionReplay {
    pub fn from_file(path: &str) -> Result<Self> {
        let reader = InstructionTraceReader::open(path)?;
        let mut replay = Self {
            reader,
            position: 0,
            buffer: Vec::new(),
            eof: false,
        };
        replay.ensure_buffered(16)?;
        Ok(replay)
    }

    fn ensure_buffered(&mut self, count: usize) -> Result<()> {
        while !self.eof && self.buffer.len() < count {
            match self.reader.read_next()? {
                Some(addr) => self.buffer.push(addr),
                None => self.eof = true,
            }
        }
        Ok(())
    }

    pub fn position(&self) -> usize {
        self.position
    }

    pub fn peek(&mut self) -> Result<Option<u64>> {
        self.ensure_buffered(1)?;
        Ok(self.buffer.first().copied())
    }

    pub fn peek_n(&mut self, n: usize) -> Result<Vec<u64>> {
        self.ensure_buffered(n)?;
        Ok(self.buffer.iter().take(n).copied().collect())
    }

    pub fn consume(&mut self) -> Result<Option<u64>> {
        self.ensure_buffered(1)?;
        if self.buffer.is_empty() {
            Ok(None)
        } else {
            self.position += 1;
            Ok(Some(self.buffer.remove(0)))
        }
    }

    pub fn verify_and_consume(&mut self, pc: u64) -> Result<bool> {
        self.ensure_buffered(1)?;
        match self.buffer.first() {
            Some(&expected) => {
                if expected == pc {
                    self.buffer.remove(0);
                    self.position += 1;
                    Ok(true)
                } else {
                    Err(anyhow::anyhow!(
                        "Instruction trace mismatch at position {}: expected 0x{:x}, got 0x{:x}",
                        self.position,
                        expected,
                        pc
                    ))
                }
            }
            None => Ok(false),
        }
    }
}

pub struct ExternalReturnsReplay {
    returns: HashMap<u64, Vec<u64>>,
}

impl ExternalReturnsReplay {
    pub fn from_file(path: &str) -> Result<Self> {
        let mut reader = BundleReader::open(path)?;
        let mut returns: HashMap<u64, Vec<u64>> = HashMap::new();

        while let Some(event) = reader.read_next_event()? {
            if let Some(TraceBundleEventKind::ExternalReturn(ret)) = event.kind {
                returns.entry(ret.return_addr).or_default().push(ret.return_value);
            }
        }

        println!("[+] Loaded {} external return addresses", returns.len());
        Ok(Self { returns })
    }

    pub fn get_return_value(&mut self, return_addr: u64) -> Option<u64> {
        let values = self.returns.get_mut(&return_addr)?;
        if values.is_empty() {
            None
        } else {
            Some(values.remove(0))
        }
    }

    pub fn has_return(&self, return_addr: u64) -> bool {
        self.returns
            .get(&return_addr)
            .map(|values| !values.is_empty())
            .unwrap_or(false)
    }
}
