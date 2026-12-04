//! `NtPrivilegeCheck` record shapes and verdict.
//!
//! `PRIVILEGE_SET` is `{ ULONG PrivilegeCount; ULONG Control;
//! LUID_AND_ATTRIBUTES Privilege[] }` with 12-byte entries (4-byte packed
//! `LUID` + `Attributes`). The caller's attributes are not consulted: an
//! entry counts when the token holds that privilege enabled, and each such
//! entry is returned with `SE_PRIVILEGE_USED_FOR_ACCESS` added. The verdict
//! is a one-byte `BOOLEAN`. Ungated so the decision is hosted-tested.

/// Bytes before the first entry.
pub(crate) const HEADER_BYTES: u64 = 8;
/// One `LUID_AND_ATTRIBUTES`.
pub(crate) const ENTRY_BYTES: u64 = 12;
/// Offset of `Attributes` in an entry.
pub(crate) const ATTRIBUTES_OFFSET: u64 = 8;
/// Width of the `BOOLEAN` verdict.
pub(crate) const RESULT_BYTES: usize = 1;
pub(crate) const PRIVILEGE_SET_ALL_NECESSARY: u32 = 1;
pub(crate) const SE_PRIVILEGE_USED_FOR_ACCESS: u32 = 0x8000_0000;

/// Address of entry `index` of a set at `base`. # C: O(1)
pub(crate) fn entry_address(base: u64, index: u64) -> Option<u64> {
    base.checked_add(HEADER_BYTES)?.checked_add(index.checked_mul(ENTRY_BYTES)?)
}

/// Mark each entry whose privilege `enabled` reports held, and return the
/// verdict for `control`. # C: O(N)
pub(crate) fn check(entries: &mut [(u64, u32)], control: u32, enabled: impl Fn(u64) -> bool) -> bool {
    let mut held = 0usize;
    for (luid, attributes) in entries.iter_mut() {
        if enabled(*luid) { held += 1; *attributes |= SE_PRIVILEGE_USED_FOR_ACCESS; }
    }
    if control & PRIVILEGE_SET_ALL_NECESSARY != 0 { held == entries.len() } else { held > 0 }
}

/// The `BOOLEAN` written to the caller. # C: O(1)
pub(crate) const fn result_record(has: bool) -> [u8; RESULT_BYTES] { [has as u8] }

#[cfg(test)]
#[path = "tests/nt_privilege_check.rs"]
mod tests;
