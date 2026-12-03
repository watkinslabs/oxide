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

/// Whether a wait can name `object`: a multi-waitable kind, or a device or
/// driver-host device manager that signals through its own sync event (a
/// console handle; a manager with queued IRPs, `31gi§2`).
/// # C: O(1)
pub(crate) fn object_waitable(object: &sched::nt_object::NtObject) -> bool {
    multi_waitable(object.kind())
        || (matches!(object.kind(), NtObjectType::Device | NtObjectType::DeviceManager) && object.event().is_some())
}

/// First satisfied-slot status; a wait-any adds the slot index.
pub(crate) const STATUS_WAIT_0: u64 = 0x0000_0000;
/// First satisfied-slot status when the acquisition took an abandoned mutant.
pub(crate) const STATUS_ABANDONED_WAIT_0: u64 = 0x0000_0080;

/// Status of a satisfied wait: slot `index` for a wait-any, slot 0 for a
/// single or wait-all wait, offset to the abandoned range when an acquired
/// mutant's previous owner terminated holding it. # C: O(1)
pub(crate) const fn satisfied(index: usize, abandoned: bool) -> u64 {
    (if abandoned { STATUS_ABANDONED_WAIT_0 } else { STATUS_WAIT_0 }) + index as u64
}

/// Consume a mutant's abandoned grant for the thread whose wait just
/// acquired `object`; false for every other kind. # C: O(1)
pub(crate) fn took_abandoned(object: &sched::nt_object::NtObject, tid: u64) -> bool {
    object.mutant().is_some_and(|mutant| mutant.take_abandoned_grant(tid))
}

#[cfg(test)]
#[path = "tests/nt_wait_handles.rs"]
mod tests;
