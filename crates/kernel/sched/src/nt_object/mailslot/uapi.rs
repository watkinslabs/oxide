//! NT mailslot status, access and information values.

/// `STATUS_SUCCESS`.
pub const STATUS_SUCCESS: u32 = 0;
/// `STATUS_INVALID_PARAMETER`: a read of a writer or a write of the mailslot.
pub const STATUS_INVALID_PARAMETER: u32 = 0xc000_000d;
/// `STATUS_SHARING_VIOLATION`: a writer open the existing writers refuse.
pub const STATUS_SHARING_VIOLATION: u32 = 0xc000_0043;
/// `STATUS_BUFFER_TOO_SMALL`: the next message does not fit the read.
pub const STATUS_BUFFER_TOO_SMALL: u32 = 0xc000_0023;
/// `STATUS_IO_TIMEOUT`: no message arrived within the read timeout.
pub const STATUS_IO_TIMEOUT: u32 = 0xc000_00b5;
/// `STATUS_NOT_IMPLEMENTED`: a class the end does not answer.
pub const STATUS_NOT_IMPLEMENTED: u32 = 0xc000_0002;
/// `STATUS_INFO_LENGTH_MISMATCH`: the record cannot hold the class.
pub const STATUS_INFO_LENGTH_MISMATCH: u32 = 0xc000_0004;

/// Severity bits of an NT error status.
pub const SEVERITY_ERROR: u32 = 0xc000_0000;

/// `FILE_SHARE_READ`: every writer open must share reading.
pub const FILE_SHARE_READ: u32 = 1;
/// `FILE_SHARE_WRITE`: writers coexist only when all share writing.
pub const FILE_SHARE_WRITE: u32 = 2;
/// `GENERIC_WRITE`.
pub const GENERIC_WRITE: u32 = 0x4000_0000;
/// `FILE_WRITE_DATA`.
pub const FILE_WRITE_DATA: u32 = 0x0002;
/// `FILE_GENERIC_READ`: the most a mailslot handle holds.
pub const FILE_GENERIC_READ: u32 = 0x0012_0089;
/// `FILE_GENERIC_WRITE`: the most a writer handle holds.
pub const FILE_GENERIC_WRITE: u32 = 0x0012_0116;

/// `MAILSLOT_NO_MESSAGE`: `NextMessageSize` of an empty mailslot.
pub const MAILSLOT_NO_MESSAGE: u32 = 0xffff_ffff;
/// Read timeout of a mailslot created with no timeout: reads wait forever.
pub const READ_TIMEOUT_NONE: i64 = -1;
/// `sizeof(FILE_MAILSLOT_QUERY_INFORMATION)`.
pub const QUERY_INFORMATION_SIZE: usize = 24;
/// `FileMailslotQueryInformation`.
pub const FILE_MAILSLOT_QUERY_INFORMATION: u32 = 26;
/// `FileMailslotSetInformation`.
pub const FILE_MAILSLOT_SET_INFORMATION: u32 = 27;

/// Object directory owning every mailslot name; the DOS `MAILSLOT` link names it.
pub const MAILSLOT_DEVICE: &str = "\\Device\\MailSlot";
