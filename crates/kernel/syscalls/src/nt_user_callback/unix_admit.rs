//! Admission of a Unix-side `KeUserModeCallback` (`31fd§7`): the calling
//! thread must be able to run Windows callbacks, and the argument block must
//! fit the user stack the level is built on.
use syscall::nt_native_callback as abi;

/// The copied block length, or the status refusing the call. A system
/// thread never entered PE and has no callback dispatcher to run.
/// # C: O(1)
pub(crate) fn admit(len: u64, callbacks_ready: bool, system_thread: bool) -> Result<usize, u64> {
    if !callbacks_ready || system_thread { return Err(abi::STATUS_INVALID_PARAMETER); }
    if len > abi::MAX_ARGS { return Err(abi::STATUS_STACK_OVERFLOW); }
    Ok(len as usize)
}
