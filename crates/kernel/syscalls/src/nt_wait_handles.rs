//! Handle arrays of the native multi-object waits (`NtWaitForMultipleObjects`,
//! `NtUserMsgWaitForMultipleObjectsEx`): slot layout and the object kinds a
//! multi-object wait admits. Both waits resolve their arrays through these.
use sched::nt_object::NtObjectType;

/// x64 `HANDLE` is pointer-sized; the array holds one per slot.
pub(crate) const HANDLE_BYTES: u64 = 8;

/// User address of slot `index` in a handle array at `base`. # C: O(1)
pub(crate) fn slot_address(base: u64, index: u32) -> Option<u64> {
    base.checked_add((index as u64).checked_mul(HANDLE_BYTES)?)
}

/// Kinds a multi-object wait can name: dispatcher objects, process and
/// thread objects, which signal when their task terminates, and jobs, which
/// signal when a termination of the job completes. # C: O(1)
pub(crate) const fn multi_waitable(kind: NtObjectType) -> bool {
    matches!(kind, NtObjectType::Event | NtObjectType::Semaphore | NtObjectType::Mutant
        | NtObjectType::Timer | NtObjectType::Process | NtObjectType::Thread | NtObjectType::Job)
}

#[cfg(test)]
#[path = "tests/nt_wait_handles.rs"]
mod tests;
