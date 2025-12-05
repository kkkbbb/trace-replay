use crate::proto::{MemAccess, ExternalReturn};
use anyhow::Result;
use prost::Message;
use std::collections::HashMap;
use std::fs::File;
use std::io::{BufReader, Read};

pub struct TraceReader {
    reader: BufReader<File>,
}

impl TraceReader {
    pub fn open(path: &str) -> Result<Self> {
        let file = File::open(path)?;
        Ok(Self {
            reader: BufReader::new(file),
        })
    }

    fn read_varint(&mut self) -> Result<Option<u64>> {
        let mut value: u64 = 0;
        let mut shift = 0;
        loop {
            let mut byte = [0u8; 1];
            if self.reader.read_exact(&mut byte).is_err() {
                if shift == 0 {
                    return Ok(None); // EOF
                }
                return Err(anyhow::anyhow!("Unexpected EOF in varint"));
            }
            value |= ((byte[0] & 0x7F) as u64) << shift;
            if byte[0] & 0x80 == 0 {
                return Ok(Some(value));
            }
            shift += 7;
            if shift >= 64 {
                return Err(anyhow::anyhow!("Varint too long"));
            }
        }
    }

    pub fn read_next(&mut self) -> Result<Option<MemAccess>> {
        let len = match self.read_varint()? {
            Some(len) => len as usize,
            None => return Ok(None),
        };

        let mut data = vec![0u8; len];
        self.reader.read_exact(&mut data)?;

        let access = MemAccess::decode(&data[..])?;
        Ok(Some(access))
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
        if access.inst_addr == pc && access.access_addr == addr && access.size == size {
            self.consume()
        } else {
            None
        }
    }
}

/// 指令执行日志读取器 - 读取8字节地址序列
pub struct InstructionTraceReader {
    reader: BufReader<File>,
}

impl InstructionTraceReader {
    pub fn open(path: &str) -> Result<Self> {
        let file = File::open(path)?;
        Ok(Self {
            reader: BufReader::new(file),
        })
    }

    pub fn read_next(&mut self) -> Result<Option<u64>> {
        let mut buf = [0u8; 8];
        match self.reader.read_exact(&mut buf) {
            Ok(_) => Ok(Some(u64::from_le_bytes(buf))),
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => Ok(None),
            Err(e) => Err(e.into()),
        }
    }
}

/// 指令执行日志回放器
pub struct InstructionReplay {
    reader: InstructionTraceReader,
    /// 当前位置索引
    position: usize,
    /// 预读取缓冲区
    buffer: Vec<u64>,
    /// 是否已到达文件末尾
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
        // 预读取一些地址
        replay.ensure_buffered(16)?;
        Ok(replay)
    }

    /// 确保缓冲区中至少有 count 个地址可用
    fn ensure_buffered(&mut self, count: usize) -> Result<()> {
        while !self.eof && self.buffer.len() < count {
            match self.reader.read_next()? {
                Some(addr) => self.buffer.push(addr),
                None => self.eof = true,
            }
        }
        Ok(())
    }

    /// 获取当前位置索引
    pub fn position(&self) -> usize {
        self.position
    }

    /// 查看当前应执行的指令地址（不消耗）
    pub fn peek(&mut self) -> Result<Option<u64>> {
        self.ensure_buffered(1)?;
        Ok(self.buffer.first().copied())
    }

    /// 查看接下来的 n 条指令地址
    pub fn peek_n(&mut self, n: usize) -> Result<Vec<u64>> {
        self.ensure_buffered(n)?;
        Ok(self.buffer.iter().take(n).copied().collect())
    }

    /// 消耗当前指令并前进
    pub fn consume(&mut self) -> Result<Option<u64>> {
        self.ensure_buffered(1)?;
        if self.buffer.is_empty() {
            Ok(None)
        } else {
            self.position += 1;
            Ok(Some(self.buffer.remove(0)))
        }
    }

    /// 验证并消耗：检查 pc 是否与日志中的地址匹配
    /// 返回 Ok(true) 匹配成功，Ok(false) 日志已耗尽，Err 不匹配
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
            None => Ok(false), // 日志已耗尽
        }
    }
}

/// 外部返回日志读取器
pub struct ExternalReturnsReader {
    reader: BufReader<File>,
}

impl ExternalReturnsReader {
    pub fn open(path: &str) -> Result<Self> {
        let file = File::open(path)?;
        Ok(Self {
            reader: BufReader::new(file),
        })
    }

    fn read_varint(&mut self) -> Result<Option<u64>> {
        let mut value: u64 = 0;
        let mut shift = 0;
        loop {
            let mut byte = [0u8; 1];
            if self.reader.read_exact(&mut byte).is_err() {
                if shift == 0 {
                    return Ok(None); // EOF
                }
                return Err(anyhow::anyhow!("Unexpected EOF in varint"));
            }
            value |= ((byte[0] & 0x7F) as u64) << shift;
            if byte[0] & 0x80 == 0 {
                return Ok(Some(value));
            }
            shift += 7;
            if shift >= 64 {
                return Err(anyhow::anyhow!("Varint too long"));
            }
        }
    }

    pub fn read_next(&mut self) -> Result<Option<ExternalReturn>> {
        let len = match self.read_varint()? {
            Some(len) => len as usize,
            None => return Ok(None),
        };

        let mut data = vec![0u8; len];
        self.reader.read_exact(&mut data)?;

        let ret = ExternalReturn::decode(&data[..])?;
        Ok(Some(ret))
    }
}

/// 外部返回日志管理器，按返回地址索引
pub struct ExternalReturnsReplay {
    /// 按返回地址索引的返回值队列（同一地址可能被调用多次）
    returns: HashMap<u64, Vec<u64>>,
}

impl ExternalReturnsReplay {
    pub fn from_file(path: &str) -> Result<Self> {
        let mut reader = ExternalReturnsReader::open(path)?;
        let mut returns: HashMap<u64, Vec<u64>> = HashMap::new();

        while let Some(ret) = reader.read_next()? {
            returns.entry(ret.return_addr).or_default().push(ret.return_value);
        }

        println!("[+] Loaded {} external return addresses", returns.len());
        Ok(Self { returns })
    }

    /// 获取指定返回地址的返回值（FIFO顺序）
    pub fn get_return_value(&mut self, return_addr: u64) -> Option<u64> {
        let values = self.returns.get_mut(&return_addr)?;
        if values.is_empty() {
            None
        } else {
            Some(values.remove(0))
        }
    }

    /// 检查是否有指定地址的返回记录
    pub fn has_return(&self, return_addr: u64) -> bool {
        self.returns.get(&return_addr).map(|v| !v.is_empty()).unwrap_or(false)
    }
}
