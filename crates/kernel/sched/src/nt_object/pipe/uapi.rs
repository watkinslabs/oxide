//! NT named-pipe status, state and control values.

/// `STATUS_SUCCESS`.
pub const STATUS_SUCCESS: u32 = 0;
/// `STATUS_PENDING`.
pub const STATUS_PENDING: u32 = 0x0000_0103;
/// `STATUS_BUFFER_OVERFLOW`: a message read returned only its head.
pub const STATUS_BUFFER_OVERFLOW: u32 = 0x8000_0005;
/// `STATUS_INVALID_PARAMETER`.
pub const STATUS_INVALID_PARAMETER: u32 = 0xc000_000d;
/// `STATUS_ACCESS_DENIED`.
pub const STATUS_ACCESS_DENIED: u32 = 0xc000_0022;
/// `STATUS_OBJECT_NAME_NOT_FOUND`.
pub const STATUS_OBJECT_NAME_NOT_FOUND: u32 = 0xc000_0034;
/// `STATUS_OBJECT_NAME_INVALID`: a name below a pipe instance.
pub const STATUS_OBJECT_NAME_INVALID: u32 = 0xc000_0033;
/// `STATUS_OBJECT_PATH_SYNTAX_BAD`: an unnamed pipe without a root.
pub const STATUS_OBJECT_PATH_SYNTAX_BAD: u32 = 0xc000_003b;
/// `STATUS_INSTANCE_NOT_AVAILABLE`.
pub const STATUS_INSTANCE_NOT_AVAILABLE: u32 = 0xc000_00ab;
/// `STATUS_PIPE_NOT_AVAILABLE`: no instance is listening.
pub const STATUS_PIPE_NOT_AVAILABLE: u32 = 0xc000_00ac;
/// `STATUS_INVALID_PIPE_STATE`.
pub const STATUS_INVALID_PIPE_STATE: u32 = 0xc000_00ad;
/// `STATUS_PIPE_BUSY`.
pub const STATUS_PIPE_BUSY: u32 = 0xc000_00ae;
/// `STATUS_ILLEGAL_FUNCTION`.
pub const STATUS_ILLEGAL_FUNCTION: u32 = 0xc000_00af;
/// `STATUS_PIPE_DISCONNECTED`.
pub const STATUS_PIPE_DISCONNECTED: u32 = 0xc000_00b0;
/// `STATUS_PIPE_CLOSING`.
pub const STATUS_PIPE_CLOSING: u32 = 0xc000_00b1;
/// `STATUS_PIPE_CONNECTED`.
pub const STATUS_PIPE_CONNECTED: u32 = 0xc000_00b2;
/// `STATUS_PIPE_LISTENING`.
pub const STATUS_PIPE_LISTENING: u32 = 0xc000_00b3;
/// `STATUS_INVALID_READ_MODE`.
pub const STATUS_INVALID_READ_MODE: u32 = 0xc000_00b4;
/// `STATUS_IO_TIMEOUT`: `FSCTL_PIPE_WAIT` expired.
pub const STATUS_IO_TIMEOUT: u32 = 0xc000_00b5;
/// `STATUS_PIPE_EMPTY`: a nonblocking read found no data.
pub const STATUS_PIPE_EMPTY: u32 = 0xc000_00d9;
/// `STATUS_CANCELLED`.
pub const STATUS_CANCELLED: u32 = 0xc000_0120;
/// `STATUS_HANDLES_CLOSED`: the issuing end was closed.
pub use crate::nt_object::STATUS_HANDLES_CLOSED;
/// `STATUS_PIPE_BROKEN`: the peer end was closed.
pub const STATUS_PIPE_BROKEN: u32 = 0xc000_014b;

/// `FILE_PIPE_DISCONNECTED_STATE`.
pub const FILE_PIPE_DISCONNECTED_STATE: u32 = 1;
/// `FILE_PIPE_LISTENING_STATE`.
pub const FILE_PIPE_LISTENING_STATE: u32 = 2;
/// `FILE_PIPE_CONNECTED_STATE`.
pub const FILE_PIPE_CONNECTED_STATE: u32 = 3;
/// `FILE_PIPE_CLOSING_STATE`.
pub const FILE_PIPE_CLOSING_STATE: u32 = 4;

/// `FILE_SHARE_READ`.
pub const FILE_SHARE_READ: u32 = 1;
/// `FILE_SHARE_WRITE`.
pub const FILE_SHARE_WRITE: u32 = 2;
/// `GENERIC_READ`.
pub const GENERIC_READ: u32 = 0x8000_0000;
/// `GENERIC_WRITE`.
pub const GENERIC_WRITE: u32 = 0x4000_0000;
/// `FILE_READ_DATA`.
pub const FILE_READ_DATA: u32 = 0x0001;
/// `FILE_WRITE_DATA`.
pub const FILE_WRITE_DATA: u32 = 0x0002;
/// `FILE_PIPE_INBOUND` configuration.
pub const FILE_PIPE_INBOUND: u32 = 0;
/// `FILE_PIPE_OUTBOUND` configuration.
pub const FILE_PIPE_OUTBOUND: u32 = 1;
/// `FILE_PIPE_FULL_DUPLEX` configuration.
pub const FILE_PIPE_FULL_DUPLEX: u32 = 2;
/// `FILE_PIPE_CLIENT_END`.
pub const FILE_PIPE_CLIENT_END: u32 = 0;
/// `FILE_PIPE_SERVER_END`.
pub const FILE_PIPE_SERVER_END: u32 = 1;
/// `FILE_SYNCHRONOUS_IO_ALERT | FILE_SYNCHRONOUS_IO_NONALERT`: a handle whose
/// I/O completes before the service returns.
pub const FILE_SYNCHRONOUS_IO: u32 = 0x0000_0030;
/// `FILE_SYNCHRONOUS_IO_ALERT`: a synchronous wait a user APC ends.
pub const FILE_SYNCHRONOUS_IO_ALERT: u32 = 0x0000_0010;
/// `FILE_OPEN` create disposition.
pub const FILE_OPEN: u32 = 1;
/// `FILE_CREATE` create disposition.
pub const FILE_CREATE: u32 = 2;
/// `FILE_OPEN_IF` create disposition.
pub const FILE_OPEN_IF: u32 = 3;
/// `FILE_CREATED` IO_STATUS information.
pub const FILE_CREATED: u64 = 2;
/// `FILE_OPENED` IO_STATUS information.
pub const FILE_OPENED: u64 = 1;

/// Object directory owning every pipe name; the DOS `PIPE` link names it.
pub const NAMED_PIPE_DEVICE: &str = "\\Device\\NamedPipe";
/// DOS-device link to the named-pipe device.
pub const NAMED_PIPE_LINK: &str = "\\??\\PIPE";
/// `STATUS_NOT_SUPPORTED`: a control the end does not implement.
pub const STATUS_NOT_SUPPORTED: u32 = 0xc000_00bb;
/// `STATUS_OBJECT_TYPE_MISMATCH`: the name holds another object type.
pub const STATUS_OBJECT_TYPE_MISMATCH: u32 = 0xc000_0024;

/// `FSCTL_PIPE_DISCONNECT`: `CTL_CODE(FILE_DEVICE_NAMED_PIPE, 1, METHOD_BUFFERED, FILE_ANY_ACCESS)`.
pub const FSCTL_PIPE_DISCONNECT: u32 = 0x0011_0004;
/// `FSCTL_PIPE_LISTEN`: function 2, buffered, any access.
pub const FSCTL_PIPE_LISTEN: u32 = 0x0011_0008;
/// `FSCTL_PIPE_PEEK`: function 3, buffered, `FILE_READ_DATA`.
pub const FSCTL_PIPE_PEEK: u32 = 0x0011_400c;
/// `FSCTL_PIPE_TRANSCEIVE`: function 5, neither, read and write data.
pub const FSCTL_PIPE_TRANSCEIVE: u32 = 0x0011_c017;
/// `FSCTL_PIPE_WAIT`: function 6, buffered, any access.
pub const FSCTL_PIPE_WAIT: u32 = 0x0011_0018;
/// `FSCTL_PIPE_IMPERSONATE`: function 7, buffered, any access.
pub const FSCTL_PIPE_IMPERSONATE: u32 = 0x0011_001c;
/// `FSCTL_PIPE_QUERY_CLIENT_PROCESS`: function 9, buffered, any access.
pub const FSCTL_PIPE_QUERY_CLIENT_PROCESS: u32 = 0x0011_0024;
/// `FSCTL_PIPE_GET_CONNECTION_ATTRIBUTE`: function 12, buffered, any access.
pub const FSCTL_PIPE_GET_CONNECTION_ATTRIBUTE: u32 = 0x0011_0030;
/// Connection attribute names, with their terminator.
pub const CLIENT_PROCESS_ID: &[u8] = b"ClientProcessId\0";
pub const SERVER_PROCESS_ID: &[u8] = b"ServerProcessId\0";
/// `STATUS_INFO_LENGTH_MISMATCH`: the output cannot hold the value.
pub const STATUS_INFO_LENGTH_MISMATCH: u32 = 0xc000_0004;
