//! Raw-input device registration for the calling NT process.
use alloc::vec::Vec;
use ipc::win32_window::rawinput::{RawInputError, RawRegistration};
use super::super::owner::{with_state, with_state_mut};

/// # C: O(N_nt_processes + N_registrations)
pub(crate) fn registered_raw_input_for_current() -> Vec<RawRegistration> {
    with_state(|state| state.raw_input_devices().to_vec()).unwrap_or_default()
}

/// # C: O(N_nt_processes + N_batch * N_registrations)
pub(crate) fn register_raw_input_for_current(batch: &[RawRegistration]) -> Result<(), RawInputError> {
    with_state_mut(|state| state.register_raw_input(batch)).unwrap_or(Err(RawInputError::NoMemory))
}

/// The raw record the calling thread last retrieved under `handle`.
/// # C: O(N_nt_processes + N_queues)
pub(crate) fn raw_record_for_current(handle: u64) -> Option<ipc::win32_window::rawinput::RawRecord> {
    let tid = super::super::owner::current_tid()?;
    with_state_mut(|state| state.raw_record_for_thread(tid, handle))?
}

/// Size of the calling thread's first queued raw record, zero for none.
/// # C: O(N_nt_processes + N_queues + N_queued)
pub(crate) fn first_raw_size_for_current() -> u32 {
    let Some(tid) = super::super::owner::current_tid() else { return 0; };
    with_state_mut(|state| state.first_raw_size_for_thread(tid)).unwrap_or(0)
}

/// Take the calling thread's queued raw records into `capacity` bytes.
/// # C: O(N_nt_processes + N_queues + N_queued)
pub(crate) fn take_raw_for_current(capacity: usize) -> ipc::win32_window::rawinput::RawBatch {
    let Some(tid) = super::super::owner::current_tid() else { return Default::default(); };
    with_state_mut(|state| state.take_raw_for_thread(tid, capacity)).unwrap_or_default()
}
