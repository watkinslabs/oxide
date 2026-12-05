//! `ObjectHandleFlagInformation` (class 4) of `NtQueryObject` and
//! `NtSetInformationObject`: the record is two `BOOLEAN` bytes
//! (`Inherit`, `ProtectFromClose`), each nonzero byte meaning set. Handle
//! values are compared as 32-bit server handles; a pseudo-handle naming the
//! caller's own process, thread or process token has no table entry, so a
//! query reads it as clear and a set is refused with `STATUS_ACCESS_DENIED`.
//! Ungated so every decision here is hosted-tested.

/// Information class of the record.
pub(crate) const OBJECT_HANDLE_FLAG_INFORMATION: u32 = 4;
/// Record size: two `BOOLEAN`s.
pub(crate) const RECORD_BYTES: usize = 2;
/// Handle-table flag bits, as the handle table stores them.
pub(crate) const HANDLE_FLAG_INHERIT: u32 = 1;
pub(crate) const HANDLE_FLAG_PROTECT_FROM_CLOSE: u32 = 2;

pub(crate) const STATUS_NOT_IMPLEMENTED: u64 = 0xc000_0002;
pub(crate) const STATUS_INVALID_BUFFER_SIZE: u64 = 0xc000_0206;
pub(crate) const STATUS_ACCESS_DENIED: u64 = 0xc000_0022;

const CURRENT_EFFECTIVE_TOKEN: u32 = 0xffff_fffa;
const CURRENT_THREAD_TOKEN: u32 = 0xffff_fffb;
const CURRENT_PROCESS_TOKEN: u32 = 0xffff_fffc;
const CURRENT_THREAD: u32 = 0xffff_fffe;
const CURRENT_PROCESS: u32 = 0xffff_ffff;
const CURRENT_PROCESS_ALT: u32 = 0x7fff_ffff;

/// The 32-bit server handle a handle word names. # C: O(1)
pub(crate) const fn server_handle(raw: u64) -> u32 { raw as u32 }

/// Whether a server handle names an object without a table entry. The
/// effective-token value always names one (the thread's or the process's
/// token); the thread-token value names one only while the thread
/// impersonates, and is otherwise a table lookup. # C: O(1)
pub(crate) const fn is_magic(handle: u32, impersonating: bool) -> bool {
    match handle {
        CURRENT_PROCESS_TOKEN | CURRENT_EFFECTIVE_TOKEN | CURRENT_THREAD | CURRENT_PROCESS | CURRENT_PROCESS_ALT => true,
        CURRENT_THREAD_TOKEN => impersonating,
        _ => false,
    }
}

/// Class and length admission, checked before the handle and the record are
/// touched. # C: O(1)
pub(crate) const fn admit(class: u32, length: u32) -> Result<(), u64> {
    if class != OBJECT_HANDLE_FLAG_INFORMATION { return Err(STATUS_NOT_IMPLEMENTED); }
    if (length as usize) < RECORD_BYTES { return Err(STATUS_INVALID_BUFFER_SIZE); }
    Ok(())
}

/// Table flags requested by a record. # C: O(1)
pub(crate) const fn flags_from_record(record: [u8; RECORD_BYTES]) -> u32 {
    let mut flags = 0;
    if record[0] != 0 { flags |= HANDLE_FLAG_INHERIT; }
    if record[1] != 0 { flags |= HANDLE_FLAG_PROTECT_FROM_CLOSE; }
    flags
}

/// Record reporting table flags. # C: O(1)
pub(crate) const fn record_from_flags(flags: u32) -> [u8; RECORD_BYTES] {
    [(flags & HANDLE_FLAG_INHERIT != 0) as u8, (flags & HANDLE_FLAG_PROTECT_FROM_CLOSE != 0) as u8]
}

#[cfg(test)]
#[path = "tests/nt_handle_flag_info.rs"]
mod tests;
