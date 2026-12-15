//! NTSTATUS values the information-class services answer with.

pub const SUCCESS: u64 = 0;
pub const DATATYPE_MISALIGNMENT: u64 = 0x8000_0002;
pub const NOT_IMPLEMENTED: u64 = 0xc000_0002;
pub const UNSUCCESSFUL: u64 = 0xc000_0001;
pub const INVALID_INFO_CLASS: u64 = 0xc000_0003;
pub const INFO_LENGTH_MISMATCH: u64 = 0xc000_0004;
pub const ACCESS_VIOLATION: u64 = 0xc000_0005;
pub const INVALID_HANDLE: u64 = 0xc000_0008;
pub const INVALID_CID: u64 = 0xc000_000b;
pub const INVALID_PARAMETER: u64 = 0xc000_000d;
pub const NO_MEMORY: u64 = 0xc000_0017;
pub const ACCESS_DENIED: u64 = 0xc000_0022;
pub const BUFFER_TOO_SMALL: u64 = 0xc000_0023;
pub const OBJECT_TYPE_MISMATCH: u64 = 0xc000_0024;
pub const PRIVILEGE_NOT_HELD: u64 = 0xc000_0061;
pub const NOT_SUPPORTED: u64 = 0xc000_00bb;
pub const PORT_NOT_SET: u64 = 0xc000_0353;
