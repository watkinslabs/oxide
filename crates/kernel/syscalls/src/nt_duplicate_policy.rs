//! `NtDuplicateObject` decisions: which requests the process-local table
//! serves, and the handle flags the duplicate carries.

use crate::nt_access::{PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS};

/// Pseudo-handle naming the calling process.
pub(crate) const CURRENT_PROCESS: u64 = u64::MAX;
/// Source-handle spellings of the calling process and thread pseudo-handles.
pub(crate) const CURRENT_PROCESS_HANDLE: u32 = 0xffff_ffff;
pub(crate) const CURRENT_THREAD_HANDLE: u32 = 0xffff_fffe;
const STATUS_ACCESS_DENIED: u64 = 0xc000_0022;
pub(crate) const DUPLICATE_CLOSE_SOURCE: u32 = 1;
pub(crate) const DUPLICATE_SAME_ACCESS: u32 = 2;
pub(crate) const DUPLICATE_SAME_ATTRIBUTES: u32 = 4;
/// Object attribute asking for an inheritable handle.
pub(crate) const OBJ_INHERIT: u32 = 0x2;
/// Handle flag a child process inherits through.
pub(crate) const HANDLE_FLAG_INHERIT: u32 = 0x1;

/// Whether this table serves the request: both processes are the caller, an
/// output slot exists and the options are known. Handle attributes are never
/// a refusal; they only choose the duplicate's flags. # C: O(1)
pub(crate) const fn duplicate_admitted(source_process: u64, target_process: u64, target: u64, options: u32) -> bool {
    source_process == CURRENT_PROCESS && target_process == CURRENT_PROCESS && target != 0
        && options & !(DUPLICATE_CLOSE_SOURCE | DUPLICATE_SAME_ACCESS | DUPLICATE_SAME_ATTRIBUTES) == 0
}

/// Handle flags of the new handle: `OBJ_INHERIT` marks it inheritable, and
/// `DUPLICATE_SAME_ATTRIBUTES` replaces that with the source handle's flags.
/// # C: O(1)
pub(crate) const fn duplicate_flags(attributes: u32, options: u32, source_flags: u32) -> u32 {
    if options & DUPLICATE_SAME_ATTRIBUTES != 0 { return source_flags; }
    if attributes & OBJ_INHERIT != 0 { HANDLE_FLAG_INHERIT } else { 0 }
}

/// What a duplication's source handle names: an entry of the caller's table,
/// or the caller's own process or thread through its pseudo-handle.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) enum Source { Table, CurrentProcess, CurrentThread }

/// # C: O(1)
pub(crate) const fn source(raw: u32) -> Source {
    match raw { CURRENT_PROCESS_HANDLE => Source::CurrentProcess, CURRENT_THREAD_HANDLE => Source::CurrentThread, _ => Source::Table }
}

/// Access the source grants: a pseudo-handle carries every right of its
/// object, a table entry its recorded mask. # C: O(1)
pub(crate) const fn source_access(source: Source, entry_access: u32) -> u32 {
    match source { Source::CurrentProcess => PROCESS_ALL_ACCESS, Source::CurrentThread => THREAD_ALL_ACCESS, Source::Table => entry_access }
}

/// Access of the duplicate: the source's with `DUPLICATE_SAME_ACCESS`, else
/// the requested mask, refused when it exceeds the source's. # C: O(1)
pub(crate) const fn duplicate_access(granted: u32, requested: u32, options: u32) -> Result<u32, u64> {
    if options & DUPLICATE_SAME_ACCESS != 0 { return Ok(granted); }
    if requested & !granted != 0 { return Err(STATUS_ACCESS_DENIED); }
    Ok(requested)
}

#[cfg(test)]
#[path = "tests/nt_duplicate_policy.rs"]
mod tests;
