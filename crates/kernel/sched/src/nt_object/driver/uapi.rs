//! Driver-host protocol values (`31gi§3`): IRP call types, the `params`
//! record a host receives, and the statuses this family returns.

pub const IRP_CALL_CREATE: u32 = 1;
pub const IRP_CALL_CLOSE: u32 = 2;
pub const IRP_CALL_READ: u32 = 3;
pub const IRP_CALL_WRITE: u32 = 4;
pub const IRP_CALL_FLUSH: u32 = 5;
pub const IRP_CALL_IOCTL: u32 = 6;
pub const IRP_CALL_VOLUME: u32 = 7;
pub const IRP_CALL_FREE: u32 = 8;
pub const IRP_CALL_CANCEL: u32 = 9;

/// Bytes of one `params` record in a `get_next_device_request` reply.
pub const IRP_PARAMS_BYTES: usize = 32;

pub const STATUS_SUCCESS: u32 = 0;
pub const STATUS_PENDING: u32 = 0x0000_0103;
pub const STATUS_BUFFER_OVERFLOW: u32 = 0x8000_0005;
pub const STATUS_INVALID_HANDLE: u32 = 0xc000_0008;
pub const STATUS_INVALID_PARAMETER: u32 = 0xc000_000d;
pub const STATUS_NO_MEMORY: u32 = 0xc000_0017;
pub const STATUS_OBJECT_TYPE_MISMATCH: u32 = 0xc000_0024;
pub const STATUS_OBJECT_NAME_INVALID: u32 = 0xc000_0033;
pub const STATUS_OBJECT_NAME_COLLISION: u32 = 0xc000_0035;
pub const STATUS_OBJECT_PATH_NOT_FOUND: u32 = 0xc000_003a;
pub const STATUS_OBJECT_PATH_SYNTAX_BAD: u32 = 0xc000_003b;
pub const STATUS_CANCELLED: u32 = 0xc000_0120;
pub const STATUS_FILE_DELETED: u32 = 0xc000_0123;

/// `FILE_SYNCHRONOUS_IO_ALERT | FILE_SYNCHRONOUS_IO_NONALERT`.
pub const FILE_SYNCHRONOUS_IO: u32 = 0x0000_0030;
/// Transfer-method bits of a control code; zero is buffered.
pub const METHOD_MASK: u32 = 3;

/// What one IRP asks the driver host to do; the host-side handle and
/// pointer fields are filled when the IRP is handed out.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum IrpCall {
    Create { access: u32, sharing: u32, options: u32 },
    Close,
    Read { key: u32, pos: u64 },
    Write { key: u32, pos: u64 },
    Flush,
    Ioctl { code: u32 },
    Volume { info_class: u32 },
    Free { obj: u64 },
    Cancel { irp: u64 },
}

impl IrpCall {
    /// Whether a caller waits on this IRP: the I/O calls. # C: O(1)
    pub const fn awaited(&self) -> bool {
        matches!(self, Self::Read { .. } | Self::Write { .. } | Self::Flush | Self::Ioctl { .. } | Self::Volume { .. })
    }

    /// The `params` record: `device`/`file_handle` fill CREATE, `file`
    /// the file-bound calls, `out_size` READ/IOCTL/VOLUME. # C: O(1)
    pub fn encode(&self, device: u64, file_handle: u32, file: u64, out_size: u32) -> [u8; IRP_PARAMS_BYTES] {
        let mut out = [0u8; IRP_PARAMS_BYTES];
        let mut put = |at: usize, value: &[u8]| out[at..at + value.len()].copy_from_slice(value);
        match *self {
            Self::Create { access, sharing, options } => {
                put(0, &IRP_CALL_CREATE.to_le_bytes()); put(4, &access.to_le_bytes()); put(8, &sharing.to_le_bytes());
                put(12, &options.to_le_bytes()); put(16, &device.to_le_bytes()); put(24, &file_handle.to_le_bytes());
            }
            Self::Close => { put(0, &IRP_CALL_CLOSE.to_le_bytes()); put(8, &file.to_le_bytes()); }
            Self::Read { key, pos } => {
                put(0, &IRP_CALL_READ.to_le_bytes()); put(4, &key.to_le_bytes()); put(8, &out_size.to_le_bytes());
                put(16, &file.to_le_bytes()); put(24, &pos.to_le_bytes());
            }
            Self::Write { key, pos } => {
                put(0, &IRP_CALL_WRITE.to_le_bytes()); put(4, &key.to_le_bytes()); put(8, &file.to_le_bytes()); put(16, &pos.to_le_bytes());
            }
            Self::Flush => { put(0, &IRP_CALL_FLUSH.to_le_bytes()); put(8, &file.to_le_bytes()); }
            Self::Ioctl { code } => {
                put(0, &IRP_CALL_IOCTL.to_le_bytes()); put(4, &code.to_le_bytes()); put(8, &out_size.to_le_bytes()); put(16, &file.to_le_bytes());
            }
            Self::Volume { info_class } => {
                put(0, &IRP_CALL_VOLUME.to_le_bytes()); put(4, &info_class.to_le_bytes()); put(8, &out_size.to_le_bytes()); put(16, &file.to_le_bytes());
            }
            Self::Free { obj } => { put(0, &IRP_CALL_FREE.to_le_bytes()); put(8, &obj.to_le_bytes()); }
            Self::Cancel { irp } => { put(0, &IRP_CALL_CANCEL.to_le_bytes()); put(8, &irp.to_le_bytes()); }
        }
        out
    }
}
