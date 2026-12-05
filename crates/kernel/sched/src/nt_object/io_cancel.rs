//! Cancellation scope of one pending NT I/O operation, shared by every
//! object family that holds operations past the issuing service: named
//! pipes and driver-host IRPs.

/// `STATUS_HANDLES_CLOSED`: the owning object's final handle was removed.
pub const STATUS_HANDLES_CLOSED: u32 = 0x8000_000a;

/// Identity used by cancellation: issuing process, issuing thread and the
/// caller's IO_STATUS_BLOCK address.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct IoOwner { pub pid: u32, pub tid: u32, pub io_status: u64 }

/// Which operations a cancel request retires.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum IoCancel {
    /// `NtCancelIoFile`: every operation the calling thread issued.
    Thread { pid: u32, tid: u32 },
    /// `NtCancelIoFileEx`: operations of the process, one status block or all.
    Process { pid: u32, io_status: Option<u64> },
}

impl IoCancel {
    /// Whether an operation issued by `owner` is in this scope. # C: O(1)
    pub const fn matches(&self, owner: IoOwner) -> bool {
        match *self {
            Self::Thread { pid, tid } => owner.pid == pid && owner.tid == tid,
            Self::Process { pid, io_status: None } => owner.pid == pid,
            Self::Process { pid, io_status: Some(io) } => owner.pid == pid && owner.io_status == io,
        }
    }
}
