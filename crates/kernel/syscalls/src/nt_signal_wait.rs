//! Native NT signal-and-wait: the wait is begun before the signal, so a
//! pulse of the waited object after the signal is the signal it takes.
//!
//! Order: a null signal handle is refused; the wait handle resolves first
//! (any waitable object); then the signal handle and its operation, whose
//! failure ends the begun wait with that status; then the select.

#![cfg(target_os = "oxide-kernel")]

use syscall::nt::{NtCall, NtObjectCall};
use sched::nt_object::{NtObjectType, NtSignalError, Select, SelectOp};

const STATUS_INVALID_PARAMETER: u64 = 0xc000_000d;
const STATUS_INVALID_HANDLE: u64 = 0xc000_0008;
const STATUS_ACCESS_DENIED: u64 = 0xc000_0022;
const STATUS_OBJECT_TYPE_MISMATCH: u64 = 0xc000_0024;
const STATUS_MUTANT_NOT_OWNED: u64 = 0xc000_0046;
const STATUS_SEMAPHORE_LIMIT_EXCEEDED: u64 = 0xc000_0047;
use crate::nt_access::{EVENT_MODIFY_STATE, SEMAPHORE_MODIFY_STATE, SYNCHRONIZE};

pub fn dispatch(call: NtCall) -> Option<u64> {
    let Ok(NtObjectCall::SignalAndWait { signal, wait, alertable, timeout }) = syscall::nt::decode_object(call) else { return None; };
    let Some(cur) = sched::live::current() else { return Some(STATUS_INVALID_PARAMETER); };
    if !cur.is_nt_personality() { return Some(STATUS_INVALID_PARAMETER); }
    if signal == 0 { return Some(STATUS_INVALID_HANDLE); }
    let objects = match crate::nt_wait::resolve(&cur, &[wait]) { Ok(objects) => objects, Err(status) => return Some(status) };
    let deadline_ns = match crate::nt_wait::deadline(&cur, timeout) { Ok(deadline) => deadline, Err(status) => return Some(status) };
    let mut select = Select::new(objects, SelectOp::Any, cur.tid as u64);
    if let Err(status) = signal_object(&cur, signal) { return Some(status); }
    Some(crate::nt_wait::run(&cur, &mut select, crate::nt_wait_handles::alertable(alertable as u64), timeout, deadline_ns))
}

/// The signal half: the handle resolves with no access, then the
/// operation's own access right is required of it. # C: O(1)
fn signal_object(cur: &sched::Task, raw: u32) -> Result<(), u64> {
    let table = cur.thread_group.nt_handles();
    let handle = sched::nt_object::NtHandle::from_raw(raw);
    let object = table.get_checked(handle, None, 0).map_err(|error| u64::from(error.status()))?;
    let needed = match object.kind() {
        NtObjectType::Event => EVENT_MODIFY_STATE,
        NtObjectType::Semaphore => SEMAPHORE_MODIFY_STATE,
        NtObjectType::Mutant => SYNCHRONIZE,
        _ => return Err(STATUS_OBJECT_TYPE_MISMATCH),
    };
    if table.get_checked(handle, None, needed).is_err() { return Err(STATUS_ACCESS_DENIED); }
    object.signal_for_wait(cur.tid as u64).map_err(|error| match error {
        NtSignalError::Unsupported => STATUS_OBJECT_TYPE_MISMATCH,
        NtSignalError::LimitExceeded => STATUS_SEMAPHORE_LIMIT_EXCEEDED,
        NtSignalError::NotOwner => STATUS_MUTANT_NOT_OWNED,
    })
}
