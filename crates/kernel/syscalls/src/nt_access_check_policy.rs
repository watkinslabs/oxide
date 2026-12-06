//! The order in which an access check refuses its arguments.
//!
//! The service takes eight arguments and refuses them in a fixed order: the
//! privilege set and its length are read before anything else, the security
//! descriptor is marshalled next, and only then is the token handle named.
//! The order is observable — a call carrying both an unreadable descriptor
//! and a handle that names nothing answers for the descriptor — so it is
//! fixed here rather than left to the order a handler happens to test in.
//!
//! An absent descriptor is not a caller error at the argument boundary: a
//! descriptor too short to be one is refused the same way whether the caller
//! passed none or passed one that cannot be read, and that refusal is the
//! same status either way.

/// A caller argument names memory the service cannot use.
pub const STATUS_ACCESS_VIOLATION: u64 = 0xc000_0005;
/// The token argument names no object.
pub const STATUS_INVALID_HANDLE: u64 = 0xc000_0008;
/// The descriptor carries a revision other than the one defined.
pub const STATUS_UNKNOWN_REVISION: u64 = 0xc000_0058;
/// `SECURITY_DESCRIPTOR_REVISION`.
pub const SECURITY_DESCRIPTOR_REVISION: u8 = 1;

/// The eight argument words, in their declared positions.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct Args {
    pub descriptor: u64,
    pub token: u64,
    pub desired_access: u32,
    pub mapping: u64,
    pub privileges: u64,
    pub return_length: u64,
    pub granted: u64,
    pub access_status: u64,
}

/// The status the argument ladder answers with, or `None` when every argument
/// is one the service can act on. `header` is the descriptor's first four
/// bytes (revision, padding, control) when they could be read at the
/// descriptor argument; a caller that passed none never has them. Either
/// form is admitted, self-relative or absolute: only the revision is judged
/// here, the rest when the descriptor is captured.
/// # C: O(1)
pub fn refusal(args: Args, header: Option<[u8; 4]>) -> Option<u64> {
    if args.privileges == 0 || args.return_length == 0 { return Some(STATUS_ACCESS_VIOLATION); }
    if args.mapping == 0 { return Some(STATUS_ACCESS_VIOLATION); }
    match header {
        None => return Some(STATUS_ACCESS_VIOLATION),
        Some(header) if header[0] != SECURITY_DESCRIPTOR_REVISION => return Some(STATUS_UNKNOWN_REVISION),
        Some(_) => {}
    }
    if args.token == 0 { return Some(STATUS_INVALID_HANDLE); }
    if args.granted == 0 || args.access_status == 0 { return Some(STATUS_ACCESS_VIOLATION); }
    None
}

/// The argument record one call carries, with each word narrowed to its own
/// declared width. The desired access is an access mask: a half, not a word.
/// # C: O(1)
pub fn args(registers: [u64; 6], frame: [u64; 2]) -> Args {
    Args {
        descriptor: registers[0], token: registers[1], desired_access: registers[2] as u32,
        mapping: registers[3], privileges: registers[4], return_length: registers[5],
        granted: frame[0], access_status: frame[1],
    }
}

pub const STATUS_NO_IMPERSONATION_TOKEN: u64 = 0xc000_005c;
pub const STATUS_BAD_IMPERSONATION_LEVEL: u64 = 0xc000_00a5;

/// Only an impersonation token above the anonymous level is used to check
/// access: a primary token is refused, then an anonymous one. # C: O(1)
pub fn token_kind(kind: sched::nt_object::TokenKind) -> Result<(), u64> {
    match kind {
        sched::nt_object::TokenKind::Primary => Err(STATUS_NO_IMPERSONATION_TOKEN),
        kind if kind.is_anonymous() => Err(STATUS_BAD_IMPERSONATION_LEVEL),
        _ => Ok(()),
    }
}

/// `STATUS_GENERIC_NOT_MAPPED` and `STATUS_INVALID_SECURITY_DESCR`.
pub const STATUS_GENERIC_NOT_MAPPED: u64 = 0xc000_00e6;
pub const STATUS_INVALID_SECURITY_DESCR: u64 = 0xc000_0079;
/// `PRIVILEGE_SET`: count and control, then 12-byte entries; never reported
/// shorter than one entry's set.
pub const PRIVILEGE_SET_HEADER_BYTES: u64 = 8;
pub const PRIVILEGE_ENTRY_BYTES: usize = 12;
const PRIVILEGE_SET_MIN_BYTES: u32 = 20;

/// The status a refused call answers. # C: O(1)
pub const fn refusal_status(refusal: ntsec::Refusal) -> u64 {
    match refusal { ntsec::Refusal::GenericNotMapped => STATUS_GENERIC_NOT_MAPPED, ntsec::Refusal::InvalidDescriptor => STATUS_INVALID_SECURITY_DESCR }
}

/// The `LUID_AND_ATTRIBUTES` entries the check used. # C: O(1)
pub fn privilege_record(privilege: Option<(u64, u32)>) -> alloc::vec::Vec<u8> {
    let mut out = alloc::vec::Vec::new();
    if let Some((luid, attributes)) = privilege { out.extend_from_slice(&luid.to_le_bytes()); out.extend_from_slice(&attributes.to_le_bytes()); }
    out
}

/// The privilege-set length reported for `entries` bytes of entries: the
/// header and entries, never less than a one-entry set. # C: O(1)
pub const fn privilege_set_length(entries: usize) -> u32 {
    let length = PRIVILEGE_SET_HEADER_BYTES as u32 + entries as u32;
    if length < PRIVILEGE_SET_MIN_BYTES { PRIVILEGE_SET_MIN_BYTES } else { length }
}

#[cfg(test)]
#[path = "tests/nt_access_check_policy.rs"]
mod tests;
