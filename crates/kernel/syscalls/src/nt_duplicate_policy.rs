//! `NtDuplicateObject` decisions: which requests the process-local table
//! serves, and the handle flags the duplicate carries.

/// Pseudo-handle naming the calling process.
pub(crate) const CURRENT_PROCESS: u64 = u64::MAX;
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

#[cfg(test)]
#[path = "tests/nt_duplicate_policy.rs"]
mod tests;
