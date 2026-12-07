//! `NtReadFile`/`NtWriteFile` on a regular file: where the transfer starts
//! and how its outcome is reported.
//!
//! | case | rule |
//! |---|---|
//! | asynchronous handle (no `FILE_SYNCHRONOUS_IO_*`) | an offset is required and must be `>= 0` (write: or `-1`), else `INVALID_PARAMETER` |
//! | offset `-2` or none (synchronous) | the file pointer |
//! | write offset `-1`, or an append-only handle | end of file |
//! | other negative offset | `INVALID_PARAMETER` |
//! | explicit offset, synchronous handle | file pointer moves to offset + transferred |
//! | read of 0 bytes at EOF with a non-zero length | `END_OF_FILE` |
//! | reported (read: success or EOF; write: success) | status block, event set, APC (read EOF: only asynchronous) |
//! | not reported | status block untouched, event reset |
//! | asynchronous and reported | returns `PENDING`; a completion value without an APC posts the port |

pub(crate) const STATUS_SUCCESS: u64 = 0;
pub(crate) const STATUS_INVALID_PARAMETER: u64 = 0xc000_000d;
pub(crate) const STATUS_END_OF_FILE: u64 = 0xc000_0011;
pub(crate) const STATUS_PENDING: u64 = 0x0000_0103;
pub(crate) const STATUS_INVALID_USER_BUFFER: u64 = 0xc000_00e8;
const FILE_SYNCHRONOUS_IO_ALERT: u32 = 0x0000_0020;
const FILE_SYNCHRONOUS_IO_NONALERT: u32 = 0x0000_0040;
/// Offset value naming the file pointer.
pub(crate) const FILE_USE_FILE_POINTER_POSITION: i64 = -2;
/// Write offset value naming the end of file.
pub(crate) const FILE_WRITE_TO_END_OF_FILE: i64 = -1;

/// Whether the handle was opened for asynchronous I/O. # C: O(1)
pub(crate) const fn asynchronous(options: u32) -> bool { options & (FILE_SYNCHRONOUS_IO_ALERT | FILE_SYNCHRONOUS_IO_NONALERT) == 0 }

/// Where one transfer starts.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) enum Start { Pointer, At(u64), End }

/// Start of a transfer from the offset argument (`None`: no pointer).
/// # C: O(1)
pub(crate) const fn start(options: u32, write: bool, append: bool, offset: Option<i64>) -> Result<Start, u64> {
    let eof_ok = write;
    if asynchronous(options) {
        match offset {
            None => return Err(STATUS_INVALID_PARAMETER),
            Some(at) if at < 0 && !(eof_ok && at == FILE_WRITE_TO_END_OF_FILE) => return Err(STATUS_INVALID_PARAMETER),
            _ => {}
        }
    }
    if write && append { return Ok(Start::End); }
    match offset {
        None => Ok(Start::Pointer),
        Some(FILE_USE_FILE_POINTER_POSITION) => Ok(Start::Pointer),
        Some(FILE_WRITE_TO_END_OF_FILE) if write => Ok(Start::End),
        Some(at) if at < 0 => Err(STATUS_INVALID_PARAMETER),
        Some(at) => Ok(Start::At(at as u64)),
    }
}

/// Status of a completed transfer of `total` of `length` bytes. # C: O(1)
pub(crate) const fn transfer_status(write: bool, total: u64, length: u32) -> u64 {
    if !write && total == 0 && length != 0 { STATUS_END_OF_FILE } else { STATUS_SUCCESS }
}

/// How one finished regular-file transfer is reported.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) struct Outcome {
    /// Status the service returns.
    pub ret: u64,
    /// Status block written and event set; otherwise the event is reset.
    pub reports: bool,
    pub queue_apc: bool,
    pub post_port: bool,
}

/// Outcome of a transfer that ended with `status`. # C: O(1)
pub(crate) const fn outcome(options: u32, write: bool, status: u64, has_apc: bool, completion_value: u64) -> Outcome {
    let async_io = asynchronous(options);
    let reports = status == STATUS_SUCCESS || (!write && status == STATUS_END_OF_FILE);
    let queue_apc = reports && has_apc && (write || status == STATUS_SUCCESS || async_io);
    let ret = if async_io && reports { STATUS_PENDING } else { status };
    let post_port = async_io && !has_apc && completion_value != 0;
    Outcome { ret, reports, queue_apc, post_port }
}

#[cfg(test)]
#[path = "tests/nt_file_rw_policy.rs"]
mod tests;
