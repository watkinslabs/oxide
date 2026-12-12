//! Decisions of the native waits (`NtWaitForSingleObject`,
//! `NtWaitForMultipleObjects`, `NtSignalAndWaitForSingleObject`, the server
//! select, the message wait, `NtDelayExecution`): argument admission, the
//! slot layout, outcome statuses and the restart of an interrupted wait.
//! The waits themselves run through `sched::nt_object::Select` (`nt_wait`).
use sched::nt_object::{SelectOp, SelectOutcome};

/// x64 `HANDLE` is pointer-sized; the array holds one per slot.
pub(crate) const HANDLE_BYTES: u64 = 8;
/// Most handles one wait names (`MAXIMUM_WAIT_OBJECTS`).
pub(crate) const WAIT_MULTIPLE_LIMIT: u32 = 64;
/// `WaitAll`; every other wait type value is a wait-any.
pub(crate) const WAIT_ALL: u32 = 0;

pub(crate) const STATUS_WAIT_0: u64 = 0x0000_0000;
/// First satisfied-slot status when the acquisition took an abandoned mutant.
pub(crate) const STATUS_ABANDONED_WAIT_0: u64 = 0x0000_0080;
pub(crate) const STATUS_USER_APC: u64 = 0x0000_00c0;
pub(crate) const STATUS_TIMEOUT: u64 = 0x0000_0102;
pub(crate) const STATUS_INVALID_HANDLE: u64 = 0xc000_0008;
pub(crate) const STATUS_OBJECT_TYPE_MISMATCH: u64 = 0xc000_0024;
/// `NtWaitForMultipleObjects` names its first argument for a bad count.
pub(crate) const STATUS_INVALID_PARAMETER_1: u64 = 0xc000_00ef;

/// User address of slot `index` in a handle array at `base`. # C: O(1)
pub(crate) fn slot_address(base: u64, index: u32) -> Option<u64> {
    base.checked_add((index as u64).checked_mul(HANDLE_BYTES)?)
}

/// A multi-object wait names 1..=64 handles; the count is refused first. # C: O(1)
pub(crate) const fn count_status(count: u32) -> Option<u64> {
    if count == 0 || count > WAIT_MULTIPLE_LIMIT { Some(STATUS_INVALID_PARAMETER_1) } else { None }
}

/// The select a wait type asks for: `WaitAll`, else wait-any. # C: O(1)
pub(crate) const fn select_op(wait_type: u32) -> SelectOp {
    if wait_type == WAIT_ALL { SelectOp::All } else { SelectOp::Any }
}

/// A pseudo-handle (the current process, thread or token forms) is refused
/// by a multi-object wait before any handle resolves. # C: O(1)
pub(crate) const fn is_pseudo_handle(raw: u64) -> bool { raw as u32 >= 0xffff_fffa }

/// The alertable `BOOLEAN` is its register's low byte. # C: O(1)
pub(crate) const fn alertable(raw: u64) -> bool { raw as u8 != 0 }

/// Status of a satisfied wait: slot `index` for a wait-any, slot 0 for a
/// single or wait-all wait, offset to the abandoned range when an acquired
/// mutant's previous owner terminated holding it. # C: O(1)
pub(crate) const fn satisfied(index: usize, abandoned: bool) -> u64 {
    (if abandoned { STATUS_ABANDONED_WAIT_0 } else { STATUS_WAIT_0 }) + index as u64
}

/// The service status of a select outcome; an interrupted select is
/// restarted (`None`), never reported. # C: O(1)
pub(crate) const fn outcome_status(outcome: SelectOutcome) -> Option<u64> {
    match outcome {
        SelectOutcome::Satisfied(done) => Some(satisfied(done.index, done.abandoned)),
        SelectOutcome::Alerted => Some(crate::nt_alert::STATUS_ALERTED),
        SelectOutcome::UserApc => Some(STATUS_USER_APC),
        SelectOutcome::TimedOut => Some(STATUS_TIMEOUT),
        SelectOutcome::Interrupted => None,
    }
}

/// The deadline a restarted wait resumes: the recorded one when the
/// restarted call names the same timeout pointer holding the same value,
/// so a Linux signal never extends a relative timeout. # C: O(1)
pub(crate) fn resumed_deadline(record: Option<sched::nt_wait_restart::Record>, timeout: u64, raw: i64) -> Option<u64> {
    record.filter(|held| held.timeout == timeout && held.raw == raw).map(|held| held.deadline_ns)
}

#[cfg(test)]
#[path = "tests/nt_wait_handles.rs"]
mod tests;
