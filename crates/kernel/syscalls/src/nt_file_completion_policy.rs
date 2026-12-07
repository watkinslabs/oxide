//! Status ladder of `NtSetInformationFile` for `FileCompletionInformation`
//! (bind a file or pipe end to a completion port) and
//! `FileIoCompletionNotificationInformation` (its notification modes).
//! Ungated so the ladder is hosted-tested; `nt_file_completion` applies it.

use crate::nt_file_status::{STATUS_ACCESS_DENIED, STATUS_INVALID_HANDLE, STATUS_INVALID_PARAMETER, STATUS_OBJECT_TYPE_MISMATCH};

pub(crate) const FILE_COMPLETION_INFORMATION: u32 = 30;
pub(crate) const FILE_IO_COMPLETION_NOTIFICATION_INFORMATION: u32 = 41;
/// `FILE_COMPLETION_INFORMATION`: port handle, then the pointer-width key.
pub(crate) const COMPLETION_INFORMATION_SIZE: u32 = 16;
pub(crate) const COMPLETION_KEY_OFFSET: u64 = 8;
/// `FILE_IO_COMPLETION_NOTIFICATION_INFORMATION`: one `ULONG` of modes.
const NOTIFICATION_INFORMATION_SIZE: u32 = 4;
const STATUS_INFO_LENGTH_MISMATCH: u64 = 0xc000_0004;
const STATUS_INVALID_PARAMETER_3: u64 = 0xc000_00f1;
const STATUS_SUCCESS: u64 = 0;

/// Whether a completion signals the object's own sync: the modes are read
/// when the signal is due, so `FILE_SKIP_SET_EVENT_ON_HANDLE` set while an
/// operation is held stops its signal too. A gone object signals nothing
/// it could be waited on through. # C: O(1)
pub(crate) const fn signals_handle(modes: Option<u32>) -> bool {
    match modes { Some(modes) => modes & SKIP_SET_EVENT_ON_HANDLE == 0, None => true }
}
/// `FILE_SKIP_SET_EVENT_ON_HANDLE`.
const SKIP_SET_EVENT_ON_HANDLE: u32 = 0x2;

/// Whether `class` is one of the two completion classes. # C: O(1)
pub(crate) const fn is_completion_class(class: u32) -> bool {
    class == FILE_COMPLETION_INFORMATION || class == FILE_IO_COMPLETION_NOTIFICATION_INFORMATION
}

/// A record shorter than its class: the binding reports the third
/// argument, the modes a length mismatch. # C: O(1)
pub(crate) const fn length_status(class: u32, length: u32) -> Option<u64> {
    if class == FILE_COMPLETION_INFORMATION && length < COMPLETION_INFORMATION_SIZE { return Some(STATUS_INVALID_PARAMETER_3); }
    if class == FILE_IO_COMPLETION_NOTIFICATION_INFORMATION && length < NOTIFICATION_INFORMATION_SIZE { return Some(STATUS_INFO_LENGTH_MISMATCH); }
    None
}

/// What the target handle is.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) enum Target {
    /// No such handle.
    Missing,
    /// A handle to an object with no file descriptor.
    NotFile,
    /// A file or pipe end: overlapped or not, bound already or not.
    File { overlapped: bool, bound: bool },
}

/// What the port handle of a binding resolves to.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) enum Port { Found, Missing, NotPort, NoModifyState }

/// Status of a binding: the file is judged before its port, so a
/// synchronous or already bound handle refuses whatever port it names.
/// # C: O(1)
pub(crate) const fn bind_status(target: Target, port: Port) -> u64 {
    match target {
        Target::Missing => STATUS_INVALID_HANDLE,
        Target::NotFile => STATUS_OBJECT_TYPE_MISMATCH,
        Target::File { overlapped: false, .. } | Target::File { bound: true, .. } => STATUS_INVALID_PARAMETER,
        Target::File { .. } => match port {
            Port::Found => STATUS_SUCCESS,
            Port::Missing => STATUS_INVALID_HANDLE,
            Port::NotPort => STATUS_OBJECT_TYPE_MISMATCH,
            Port::NoModifyState => STATUS_ACCESS_DENIED,
        },
    }
}

/// Status of a notification-mode change. # C: O(1)
pub(crate) const fn modes_status(target: Target) -> u64 {
    match target {
        Target::Missing => STATUS_INVALID_HANDLE,
        Target::NotFile => STATUS_OBJECT_TYPE_MISMATCH,
        Target::File { overlapped: false, .. } => STATUS_INVALID_PARAMETER,
        Target::File { .. } => STATUS_SUCCESS,
    }
}

#[cfg(test)] #[path = "tests/nt_file_completion_policy.rs"] mod tests;
