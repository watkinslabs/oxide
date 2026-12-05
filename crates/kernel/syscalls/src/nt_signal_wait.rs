//! Native NT signal-and-wait operation.

#![cfg(target_os = "oxide-kernel")]

use syscall::nt::{NtCall, NtObjectCall};

const STATUS_INVALID_PARAMETER: u64 = 0xc000_000d;
const STATUS_TIMEOUT: u64 = 0x0000_0102;
const STATUS_ALERTED: u64 = 0x0000_0101;
const STATUS_USER_APC: u64 = 0x0000_00c0;
const STATUS_OBJECT_TYPE_MISMATCH: u64 = 0xc000_0024;
const STATUS_MUTANT_NOT_OWNED: u64 = 0xc000_0046;
const STATUS_SEMAPHORE_LIMIT_EXCEEDED: u64 = 0xc000_0047;
use crate::nt_access::{EVENT_MODIFY_STATE, SEMAPHORE_MODIFY_STATE, SYNCHRONIZE};

pub fn dispatch(call: NtCall) -> Option<u64> {
    let Ok(NtObjectCall::SignalAndWait { signal, wait, alertable, timeout }) = syscall::nt::decode_object(call) else { return None; };
    let Some(cur) = sched::live::current() else { return Some(STATUS_INVALID_PARAMETER); };
    // The alertable flag is a one-byte BOOLEAN; any nonzero value is true.
    let alertable = crate::nt_obj_sig::boolean(alertable as u64);
    if !cur.is_nt_personality() { return Some(STATUS_INVALID_PARAMETER); }
    let table = cur.thread_group.nt_handles();
    let signal = sched::nt_object::NtHandle::from_raw(signal);
    // Each handle is judged on one snapshot: absent, then the wrong type,
    // then the right that type's operation needs.
    let signal_object = match table.get_checked(signal, None, 0) { Ok(object) => object, Err(error) => return Some(u64::from(error.status())) };
    let signal_access = match signal_object.kind() {
        sched::nt_object::NtObjectType::Event => EVENT_MODIFY_STATE,
        sched::nt_object::NtObjectType::Semaphore => SEMAPHORE_MODIFY_STATE,
        sched::nt_object::NtObjectType::Mutant => SYNCHRONIZE,
        _ => return Some(STATUS_OBJECT_TYPE_MISMATCH),
    };
    let signal_object = match table.get_checked(signal, Some(signal_object.kind()), signal_access) { Ok(object) => object, Err(error) => return Some(u64::from(error.status())) };
    let wait = sched::nt_object::NtHandle::from_raw(wait);
    let wait_object = match table.get_checked(wait, None, SYNCHRONIZE) { Ok(object) => object, Err(error) => return Some(u64::from(error.status())) };
    if !matches!(wait_object.kind(), sched::nt_object::NtObjectType::Event | sched::nt_object::NtObjectType::Semaphore | sched::nt_object::NtObjectType::Mutant | sched::nt_object::NtObjectType::Timer) {
        return Some(STATUS_OBJECT_TYPE_MISMATCH);
    }
    let deadline = match crate::nt_dispatch::wait_deadline(timeout) { Ok(deadline) => deadline, Err(status) => return Some(status) };
    // Validate both handles and the timeout before changing the signal
    // object. The wait operand is fully admitted before signaling so an
    // invalid wait cannot produce a successful signal side effect.
    if let Err(error) = signal_object.signal_for_wait(cur.tid as u64) {
        return Some(match error {
            sched::nt_object::NtSignalError::Unsupported => STATUS_OBJECT_TYPE_MISMATCH,
            sched::nt_object::NtSignalError::LimitExceeded => STATUS_SEMAPHORE_LIMIT_EXCEEDED,
            sched::nt_object::NtSignalError::NotOwner => STATUS_MUTANT_NOT_OWNED,
        });
    }
    let outcome = if let Some(event) = wait_object.event() {
        if alertable { unsafe { event.wait_alertable(deadline, timekeeper::monotonic_ns, || cur.nt_apc_queue.request_delivery()) }.into() }
        else { unsafe { event.wait(deadline, timekeeper::monotonic_ns) }.into() }
    } else if let Some(semaphore) = wait_object.semaphore() {
        if alertable { unsafe { semaphore.wait_alertable(deadline, timekeeper::monotonic_ns, || cur.nt_apc_queue.request_delivery()) } }
        else { unsafe { semaphore.wait(deadline, timekeeper::monotonic_ns).into() } }
    } else if let Some(mutant) = wait_object.mutant() {
        if alertable { unsafe { mutant.wait_alertable(cur.tid as u64, deadline, timekeeper::monotonic_ns, || cur.nt_apc_queue.request_delivery()) } }
        else { unsafe { mutant.wait(cur.tid as u64, deadline, timekeeper::monotonic_ns).into() } }
    } else if let Some(timer) = wait_object.timer() {
        if alertable { unsafe { timer.wait_alertable(deadline, timekeeper::monotonic_ns, || cur.nt_apc_queue.request_delivery()) } }
        else { unsafe { timer.wait(deadline, timekeeper::monotonic_ns).into() } }
    } else {
        return Some(STATUS_OBJECT_TYPE_MISMATCH);
    };
    Some(match outcome {
        sched::live::NtWaitOutcome::Ready => crate::nt_wait_handles::satisfied(0, crate::nt_wait_handles::took_abandoned(&wait_object, cur.tid as u64)),
        sched::live::NtWaitOutcome::TimedOut => STATUS_TIMEOUT,
        sched::live::NtWaitOutcome::UserApc => STATUS_USER_APC,
        sched::live::NtWaitOutcome::Interrupted => STATUS_ALERTED,
    })
}
