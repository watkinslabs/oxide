//! Catalog exec failures at the tagged syscall boundary.

/// Preserve a pending syscall restart until the common return-to-user path
/// reissues the original tagged selector. Terminal failures carry NTSTATUS.
/// # C: O(1)
pub(super) fn return_value(error: i64) -> u64 {
    const STATUS_NO_MEMORY: u64 = 0xc000_0017;
    const STATUS_INVALID_IMAGE_FORMAT: u64 = 0xc000_007b;
    if error == syscall::restart::restart_nointr() { error as u64 }
    else if error == -(syscall::errno::Errno::Enomem.as_i32() as i64) { STATUS_NO_MEMORY }
    else { STATUS_INVALID_IMAGE_FORMAT }
}
