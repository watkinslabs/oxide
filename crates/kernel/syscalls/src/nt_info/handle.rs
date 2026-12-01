//! Handle admission shared by the process and thread information services.
//!
//! Order: a missing handle is INVALID_HANDLE, an object of another type is
//! OBJECT_TYPE_MISMATCH, and only then is the granted access checked. A
//! pseudo handle always carries every right.

use super::status::{ACCESS_DENIED, INVALID_HANDLE, OBJECT_TYPE_MISMATCH};

pub const CURRENT_PROCESS: u64 = u64::MAX;
pub const CURRENT_THREAD: u64 = u64::MAX - 1;

pub const PROCESS_SET_INFORMATION: u32 = 0x0200;
pub const PROCESS_QUERY_INFORMATION: u32 = 0x0400;
pub const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
pub const THREAD_SET_INFORMATION: u32 = 0x0020;
pub const THREAD_QUERY_INFORMATION: u32 = 0x0040;
pub const THREAD_SET_LIMITED_INFORMATION: u32 = 0x0400;
pub const THREAD_QUERY_LIMITED_INFORMATION: u32 = 0x0800;

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum Kind { Process, Thread, Other }

/// What one raw handle value names in the caller's table.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum Named { CurrentProcess, CurrentThread, Entry { kind: Kind, granted: u32 }, Missing }

/// Rights a grant carries implicitly: full query or set rights include the
/// limited form of the same right. # C: O(1)
pub const fn effective(kind: Kind, granted: u32) -> u32 {
    match kind {
        Kind::Process if granted & PROCESS_QUERY_INFORMATION != 0 => granted | PROCESS_QUERY_LIMITED_INFORMATION,
        Kind::Thread => {
            let mut access = granted;
            if granted & THREAD_QUERY_INFORMATION != 0 { access |= THREAD_QUERY_LIMITED_INFORMATION; }
            if granted & THREAD_SET_INFORMATION != 0 { access |= THREAD_SET_LIMITED_INFORMATION; }
            access
        }
        _ => granted,
    }
}

/// Admit one handle for an object of `expected` kind with `required` rights.
/// # C: O(1)
pub const fn admit(expected: Kind, named: Named, required: u32) -> Result<(), u64> {
    let kind = match named {
        Named::Missing => return Err(INVALID_HANDLE),
        Named::CurrentProcess => Kind::Process,
        Named::CurrentThread => Kind::Thread,
        Named::Entry { kind, .. } => kind,
    };
    if !matches!((kind, expected), (Kind::Process, Kind::Process) | (Kind::Thread, Kind::Thread)) {
        return Err(OBJECT_TYPE_MISMATCH);
    }
    if let Named::Entry { kind, granted } = named {
        if effective(kind, granted) & required != required { return Err(ACCESS_DENIED); }
    }
    Ok(())
}
