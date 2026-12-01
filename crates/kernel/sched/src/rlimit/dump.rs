// Core-file admission, per-record write charging, and the pipe recursion guard.

/// The pipe helper inherits this soft and hard limit. A second pipe dump
/// triggered by that helper would recursively launch another helper.
pub const PIPE_HELPER_LIMIT: u64 = 1;

/// # C: O(1)
pub fn emit_admits(written: u64, nr: u64, limit: u64) -> bool {
    nr <= limit.saturating_sub(written)
}

/// Refuse file creation below the executable format's minimum core size.
/// # C: O(1)
pub const fn file_dump_enabled(limit: u64, minimum: u64) -> bool { limit >= minimum }

/// # C: O(1)
pub const fn pipe_dump_enabled(limit: u64) -> bool { limit != PIPE_HELPER_LIMIT }

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rlimit::INFINITY;

    #[test]
    fn admission_is_destination_specific() {
        let min = hal::PAGE_SIZE_BYTES;
        assert!(!file_dump_enabled(min - 1, min));
        assert!(file_dump_enabled(min, min));
        assert!(pipe_dump_enabled(0));
        assert!(!pipe_dump_enabled(PIPE_HELPER_LIMIT));
        assert!(pipe_dump_enabled(INFINITY));
    }

    #[test]
    fn only_a_whole_record_fits_the_remaining_budget() {
        assert!(emit_admits(3, 7, 10));
        assert!(!emit_admits(3, 8, 10));
        assert!(!emit_admits(INFINITY - 1, 2, INFINITY));
    }
}
