use prost::Message;

#[derive(Clone, PartialEq, Message)]
pub struct MemAccess {
    #[prost(uint64, tag = "1")]
    pub inst_addr: u64,
    #[prost(uint64, tag = "2")]
    pub access_addr: u64,
    #[prost(uint64, tag = "3")]
    pub value: u64,
    #[prost(uint32, tag = "4")]
    pub size: u32,
}

#[derive(Clone, PartialEq, Message)]
pub struct ExternalReturn {
    #[prost(uint64, tag = "1")]
    pub return_addr: u64,     // 返回到的地址（即调用指令的下一条指令）
    #[prost(uint64, tag = "2")]
    pub return_value: u64,    // 返回值 (x0)
}

#[derive(Clone, PartialEq, Message)]
pub struct Request {
    #[prost(enumeration = "Command", tag = "1")]
    pub cmd: i32,
    #[prost(message, optional, tag = "10")]
    pub load_so: Option<LoadSoRequest>,
    #[prost(message, optional, tag = "11")]
    pub setup_stack: Option<SetupStackRequest>,
    #[prost(message, optional, tag = "12")]
    pub emulate: Option<EmulateRequest>,
    #[prost(message, optional, tag = "13")]
    pub read_reg: Option<ReadRegRequest>,
    #[prost(message, optional, tag = "14")]
    pub write_reg: Option<WriteRegRequest>,
    #[prost(message, optional, tag = "15")]
    pub read_mem: Option<ReadMemRequest>,
    #[prost(message, optional, tag = "16")]
    pub write_mem: Option<WriteMemRequest>,
    #[prost(message, optional, tag = "17")]
    pub map_mem: Option<MapMemRequest>,
    #[prost(message, optional, tag = "18")]
    pub step: Option<StepRequest>,
    #[prost(message, optional, tag = "19")]
    pub load_trace: Option<LoadTraceRequest>,
    #[prost(message, optional, tag = "20")]
    pub mem_maps: Option<MemMapsRequest>,
    #[prost(message, optional, tag = "21")]
    pub get_info: Option<GetInfoRequest>,
    #[prost(message, optional, tag = "22")]
    pub enable_auto_map: Option<EnableAutoMapRequest>,
    #[prost(message, optional, tag = "23")]
    pub load_external_returns: Option<LoadExternalReturnsRequest>,
    #[prost(message, optional, tag = "24")]
    pub reset: Option<ResetRequest>,
    #[prost(message, optional, tag = "25")]
    pub load_instruction_trace: Option<LoadInstructionTraceRequest>,
    #[prost(message, optional, tag = "26")]
    pub get_trace_position: Option<GetTracePositionRequest>,
    #[prost(message, optional, tag = "27")]
    pub get_upcoming_instructions: Option<GetUpcomingInstructionsRequest>,
    #[prost(message, optional, tag = "28")]
    pub run_to: Option<RunToRequest>,
    #[prost(message, optional, tag = "29")]
    pub query_read_history: Option<QueryReadHistoryRequest>,
    #[prost(message, optional, tag = "30")]
    pub query_write_history: Option<QueryWriteHistoryRequest>,
    #[prost(message, optional, tag = "31")]
    pub get_dynamic_regions: Option<GetDynamicRegionsRequest>,
}

#[derive(Clone, PartialEq, Message)]
pub struct Response {
    #[prost(bool, tag = "1")]
    pub success: bool,
    #[prost(string, tag = "2")]
    pub error: String,
    #[prost(message, optional, tag = "10")]
    pub read_reg: Option<ReadRegResponse>,
    #[prost(message, optional, tag = "11")]
    pub read_mem: Option<ReadMemResponse>,
    #[prost(message, optional, tag = "12")]
    pub step: Option<StepResponse>,
    #[prost(message, optional, tag = "13")]
    pub mem_maps: Option<MemMapsResponse>,
    #[prost(message, optional, tag = "14")]
    pub get_info: Option<GetInfoResponse>,
    #[prost(message, optional, tag = "15")]
    pub get_trace_position: Option<GetTracePositionResponse>,
    #[prost(message, optional, tag = "16")]
    pub get_upcoming_instructions: Option<GetUpcomingInstructionsResponse>,
    #[prost(message, optional, tag = "17")]
    pub run_to: Option<RunToResponse>,
    #[prost(message, optional, tag = "18")]
    pub query_read_history: Option<QueryReadHistoryResponse>,
    #[prost(message, optional, tag = "19")]
    pub query_write_history: Option<QueryWriteHistoryResponse>,
    #[prost(message, optional, tag = "20")]
    pub get_dynamic_regions: Option<GetDynamicRegionsResponse>,
}

#[derive(Clone, PartialEq, Message)]
pub struct LoadSoRequest {
    #[prost(string, tag = "1")]
    pub path: String,
    #[prost(uint64, tag = "2")]
    pub base_addr: u64,
}

#[derive(Clone, PartialEq, Message)]
pub struct SetupStackRequest {
    #[prost(uint64, tag = "1")]
    pub stack_base: u64,
    #[prost(uint64, tag = "2")]
    pub stack_size: u64,
}

#[derive(Clone, PartialEq, Message)]
pub struct EmulateRequest {
    #[prost(uint64, tag = "1")]
    pub entry: u64,
    #[prost(uint64, tag = "2")]
    pub end: u64,
    #[prost(uint64, tag = "3")]
    pub timeout: u64,
    #[prost(uint64, tag = "4")]
    pub count: u64,
}

#[derive(Clone, PartialEq, Message)]
pub struct ReadRegRequest {
    #[prost(uint32, tag = "1")]
    pub reg_id: u32,
}

#[derive(Clone, PartialEq, Message)]
pub struct ReadRegResponse {
    #[prost(uint64, tag = "1")]
    pub value: u64,
}

#[derive(Clone, PartialEq, Message)]
pub struct WriteRegRequest {
    #[prost(uint32, tag = "1")]
    pub reg_id: u32,
    #[prost(uint64, tag = "2")]
    pub value: u64,
}

#[derive(Clone, PartialEq, Message)]
pub struct ReadMemRequest {
    #[prost(uint64, tag = "1")]
    pub addr: u64,
    #[prost(uint64, tag = "2")]
    pub size: u64,
}

#[derive(Clone, PartialEq, Message)]
pub struct ReadMemResponse {
    #[prost(bytes = "vec", tag = "1")]
    pub data: Vec<u8>,
}

#[derive(Clone, PartialEq, Message)]
pub struct WriteMemRequest {
    #[prost(uint64, tag = "1")]
    pub addr: u64,
    #[prost(bytes = "vec", tag = "2")]
    pub data: Vec<u8>,
}

#[derive(Clone, PartialEq, Message)]
pub struct MapMemRequest {
    #[prost(uint64, tag = "1")]
    pub addr: u64,
    #[prost(uint64, tag = "2")]
    pub size: u64,
    #[prost(uint32, tag = "3")]
    pub perm: u32,
}

#[derive(Clone, PartialEq, Message)]
pub struct StepRequest {}

#[derive(Clone, PartialEq, Message)]
pub struct StepResponse {
    #[prost(uint64, tag = "1")]
    pub pc: u64,
}

#[derive(Clone, PartialEq, Message)]
pub struct LoadTraceRequest {
    #[prost(string, tag = "1")]
    pub path: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct MemMapsRequest {}

#[derive(Clone, PartialEq, Message)]
pub struct MemRegion {
    #[prost(uint64, tag = "1")]
    pub begin: u64,
    #[prost(uint64, tag = "2")]
    pub end: u64,
    #[prost(uint32, tag = "3")]
    pub perm: u32,
}

#[derive(Clone, PartialEq, Message)]
pub struct MemMapsResponse {
    #[prost(message, repeated, tag = "1")]
    pub regions: Vec<MemRegion>,
}

#[derive(Clone, PartialEq, Message)]
pub struct GetInfoRequest {}

#[derive(Clone, PartialEq, Message)]
pub struct GetInfoResponse {
    #[prost(uint64, tag = "1")]
    pub so_base: u64,
    #[prost(bool, tag = "2")]
    pub so_loaded: bool,
    #[prost(bool, tag = "3")]
    pub trace_loaded: bool,
    #[prost(bool, tag = "4")]
    pub stack_setup: bool,
    #[prost(bool, tag = "5")]
    pub inst_trace_loaded: bool,
}

#[derive(Clone, PartialEq, Message)]
pub struct EnableAutoMapRequest {}

#[derive(Clone, PartialEq, Message)]
pub struct LoadExternalReturnsRequest {
    #[prost(string, tag = "1")]
    pub path: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct ResetRequest {}

#[derive(Clone, PartialEq, Message)]
pub struct LoadInstructionTraceRequest {
    #[prost(string, tag = "1")]
    pub path: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct GetTracePositionRequest {}

#[derive(Clone, PartialEq, Message)]
pub struct GetTracePositionResponse {
    /// 当前trace日志位置索引
    #[prost(uint64, tag = "1")]
    pub position: u64,
    /// 当前trace日志中应执行的地址
    #[prost(uint64, tag = "2")]
    pub expected_pc: u64,
    /// unicorn当前PC
    #[prost(uint64, tag = "3")]
    pub current_pc: u64,
    /// 是否匹配
    #[prost(bool, tag = "4")]
    pub matched: bool,
}

#[derive(Clone, PartialEq, Message)]
pub struct GetUpcomingInstructionsRequest {
    #[prost(uint32, tag = "1")]
    pub count: u32,
}

#[derive(Clone, PartialEq, Message)]
pub struct GetUpcomingInstructionsResponse {
    /// 接下来要执行的指令地址列表
    #[prost(uint64, repeated, tag = "1")]
    pub addresses: Vec<u64>,
}

#[derive(Clone, PartialEq, Message)]
pub struct RunToRequest {
    /// 目标地址
    #[prost(uint64, tag = "1")]
    pub target_addr: u64,
    /// 最大执行步数（0表示无限制）
    #[prost(uint64, tag = "2")]
    pub max_steps: u64,
}

#[derive(Clone, PartialEq, Message)]
pub struct RunToResponse {
    /// 最终PC地址
    #[prost(uint64, tag = "1")]
    pub final_pc: u64,
    /// 执行的步数
    #[prost(uint64, tag = "2")]
    pub steps_executed: u64,
    /// 是否到达目标地址
    #[prost(bool, tag = "3")]
    pub reached_target: bool,
}

/// 内存访问记录（用于协议传输）
#[derive(Clone, PartialEq, Message)]
pub struct MemAccessRecordProto {
    /// 执行访问的指令地址
    #[prost(uint64, tag = "1")]
    pub pc: u64,
    /// 被访问的内存地址
    #[prost(uint64, tag = "2")]
    pub addr: u64,
    /// 读取或写入的值
    #[prost(uint64, tag = "3")]
    pub value: u64,
    /// 访问大小 (1, 2, 4, 8)
    #[prost(uint32, tag = "4")]
    pub size: u32,
}

/// 查询读取历史请求
#[derive(Clone, PartialEq, Message)]
pub struct QueryReadHistoryRequest {
    /// 要查询的内存地址
    #[prost(uint64, tag = "1")]
    pub addr: u64,
}

/// 查询读取历史响应
#[derive(Clone, PartialEq, Message)]
pub struct QueryReadHistoryResponse {
    /// 读取历史记录列表
    #[prost(message, repeated, tag = "1")]
    pub records: Vec<MemAccessRecordProto>,
}

/// 查询写入历史请求
#[derive(Clone, PartialEq, Message)]
pub struct QueryWriteHistoryRequest {
    /// 要查询的内存地址
    #[prost(uint64, tag = "1")]
    pub addr: u64,
}

/// 查询写入历史响应
#[derive(Clone, PartialEq, Message)]
pub struct QueryWriteHistoryResponse {
    /// 写入历史记录列表
    #[prost(message, repeated, tag = "1")]
    pub records: Vec<MemAccessRecordProto>,
}

/// 获取动态执行内存区域请求
#[derive(Clone, PartialEq, Message)]
pub struct GetDynamicRegionsRequest {}

/// 动态执行内存区域
#[derive(Clone, PartialEq, Message)]
pub struct DynamicExecRegionProto {
    #[prost(uint64, tag = "1")]
    pub start_addr: u64,
    #[prost(uint64, tag = "2")]
    pub end_addr: u64,
    #[prost(uint32, tag = "3")]
    pub perm: u32,
    #[prost(string, tag = "4")]
    pub path: String,
    #[prost(bytes = "vec", tag = "5")]
    pub data: Vec<u8>,
}

/// 获取动态执行内存区域响应
#[derive(Clone, PartialEq, Message)]
pub struct GetDynamicRegionsResponse {
    #[prost(message, repeated, tag = "1")]
    pub regions: Vec<DynamicExecRegionProto>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
#[repr(i32)]
pub enum Command {
    #[default]
    LoadSo = 0,
    SetupStack = 1,
    Emulate = 2,
    ReadReg = 3,
    WriteReg = 4,
    ReadMem = 5,
    WriteMem = 6,
    MapMem = 7,
    Step = 8,
    LoadTrace = 9,
    MemMaps = 10,
    GetInfo = 11,
    EnableAutoMap = 12,
    LoadExternalReturns = 13,
    Reset = 14,
    LoadInstructionTrace = 15,
    GetTracePosition = 16,
    GetUpcomingInstructions = 17,
    RunTo = 18,
    QueryReadHistory = 19,
    QueryWriteHistory = 20,
    GetDynamicRegions = 21,
}

impl Command {
    pub fn from_i32(v: i32) -> Option<Self> {
        match v {
            0 => Some(Command::LoadSo),
            1 => Some(Command::SetupStack),
            2 => Some(Command::Emulate),
            3 => Some(Command::ReadReg),
            4 => Some(Command::WriteReg),
            5 => Some(Command::ReadMem),
            6 => Some(Command::WriteMem),
            7 => Some(Command::MapMem),
            8 => Some(Command::Step),
            9 => Some(Command::LoadTrace),
            10 => Some(Command::MemMaps),
            11 => Some(Command::GetInfo),
            12 => Some(Command::EnableAutoMap),
            13 => Some(Command::LoadExternalReturns),
            14 => Some(Command::Reset),
            15 => Some(Command::LoadInstructionTrace),
            16 => Some(Command::GetTracePosition),
            17 => Some(Command::GetUpcomingInstructions),
            18 => Some(Command::RunTo),
            19 => Some(Command::QueryReadHistory),
            20 => Some(Command::QueryWriteHistory),
            21 => Some(Command::GetDynamicRegions),
            _ => None,
        }
    }
}

impl TryFrom<i32> for Command {
    type Error = ();
    fn try_from(v: i32) -> Result<Self, Self::Error> {
        Self::from_i32(v).ok_or(())
    }
}
