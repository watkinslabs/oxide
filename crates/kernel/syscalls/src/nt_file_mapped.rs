//! Truncation of a user-mapped file. A file that a section or one of its
//! views maps may not lose bytes under the mapping: an open that truncates
//! an existing file (supersede, overwrite, overwrite-if) fails, after the
//! sharing check, and an end-of-file change that shrinks it fails; growing
//! stays allowed. Ungated so the rule is hosted-tested.

/// The file is mapped by a section or a view.
pub(crate) const STATUS_USER_MAPPED_FILE: u64 = 0xc000_0243;

/// Refusal of an open-truncate of an existing file. # C: O(1)
pub(crate) const fn open_truncate_status(mapped: bool) -> Option<u64> {
    if mapped { Some(STATUS_USER_MAPPED_FILE) } else { None }
}

/// Refusal of setting end-of-file to `eof` on a file of `size` bytes. # C: O(1)
pub(crate) const fn set_eof_status(mapped: bool, size: u64, eof: u64) -> Option<u64> {
    if mapped && eof < size { Some(STATUS_USER_MAPPED_FILE) } else { None }
}

#[cfg(test)]
#[path = "tests/nt_file_mapped.rs"]
mod tests;
