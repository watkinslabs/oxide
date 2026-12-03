//! Creation parameters of one named pipe and the create-time admission ladder.

use super::uapi::{FILE_SHARE_READ, FILE_SHARE_WRITE, STATUS_ACCESS_DENIED, STATUS_INVALID_PARAMETER};

/// Parameters fixed by the first `NtCreateNamedPipeFile` for a name.
/// Nonzero `pipe_type`/`read_mode`/`completion_mode` select message type,
/// message read mode and nonblocking completion.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct NtPipeConfig {
    pub pipe_type: u32,
    pub read_mode: u32,
    pub completion_mode: u32,
    pub max_instances: u32,
    pub inbound_quota: u32,
    pub outbound_quota: u32,
    pub timeout_100ns: i64,
    pub sharing: u32,
}

impl NtPipeConfig {
    /// Whether every write is one message.
    pub const fn message_type(&self) -> bool { self.pipe_type != 0 }
    /// Whether the creating server end reads whole messages.
    pub const fn message_read(&self) -> bool { self.read_mode != 0 }
    /// Whether the creating server end completes instead of queueing.
    pub const fn nonblocking(&self) -> bool { self.completion_mode != 0 }

    /// Create-time admission before any name lookup: sharing must be a
    /// nonempty subset of read|write, a message read mode needs a message
    /// pipe, and the caller must request some access. # C: O(1)
    pub const fn admit(&self, access: u32) -> Result<(), u32> {
        if self.sharing == 0 || self.sharing & !(FILE_SHARE_READ | FILE_SHARE_WRITE) != 0
            || (!self.message_type() && self.message_read()) {
            return Err(STATUS_INVALID_PARAMETER);
        }
        if access == 0 { return Err(STATUS_ACCESS_DENIED); }
        Ok(())
    }
}
