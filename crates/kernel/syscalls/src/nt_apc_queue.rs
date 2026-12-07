//! `NtQueueApcThread` / `NtQueueApcThreadEx` / `NtQueueApcThreadEx2`: queue
//! a user APC to a thread.
//!
//! Order: the reserve is bound (`nt_reserve::bind_apc_reserve`), then the
//! thread resolved, then the flags admitted. A refusal after binding drops
//! the binding, leaving the reserve free.

#![cfg(target_os = "oxide-kernel")]

use syscall::nt::{NtCall, NtService};

use crate::nt_dispatch::{resolve_thread_target, stack_argument, STATUS_INVALID_PARAMETER, STATUS_NO_MEMORY};

const STATUS_SUCCESS: u64 = 0;
const STATUS_ACCESS_DENIED: u64 = 0xc000_0022;
const STATUS_NOT_SUPPORTED: u64 = 0xc000_00bb;
const THREAD_SET_CONTEXT: u32 = crate::nt_access::THREAD_SET_CONTEXT;

/// The queueing services, `None` for any other. # C: O(1)
pub(crate) fn dispatch(call: NtCall) -> Option<u64> {
    if !matches!(call.service, NtService::NtQueueApcThread | NtService::NtQueueApcThreadEx | NtService::NtQueueApcThreadEx2) { return None; }
    Some(queue(call))
}

/// One decoded request: `(thread, reserve, flags, routine, arguments)`.
type Request = (u64, u64, u32, u64, [u64; 3]);

/// Decode the three services' argument forms. # C: O(1)
fn decode(call: NtCall) -> Option<Request> {
    let a = call.args;
    match call.service {
        NtService::NtQueueApcThread => Some((a.a0, 0, 0, a.a1, [a.a2, a.a3, a.a4])),
        // NtQueueApcThreadEx(ThreadHandle, ReserveHandle | ApcFlags,
        // ApcRoutine, ApcArgument1, ApcArgument2, ApcArgument3).
        NtService::NtQueueApcThreadEx => {
            let (reserve, flags) = crate::nt_reserve::split_ex(a.a1);
            Some((a.a0, reserve, flags, a.a2, [a.a3, a.a4, a.a5]))
        }
        // NtQueueApcThreadEx2(ThreadHandle, ReserveHandle, ApcFlags,
        // ApcRoutine, ApcArgument1, ApcArgument2, ApcArgument3). The seventh
        // word is read only after the tagged entry has selected the NT path
        // and the first six words are present.
        _ => Some((a.a0, a.a1, a.a2 as u32, a.a3, [a.a4, a.a5, stack_argument(6)?])),
    }
}

/// # C: O(1) plus one wake
fn queue(call: NtCall) -> u64 {
    let Some(cur) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
    if !cur.is_nt_personality() { return STATUS_INVALID_PARAMETER; }
    let table = cur.thread_group.nt_handles();
    let Some((thread, reserve, flags, routine, [argument1, argument2, argument3])) = decode(call) else { return STATUS_INVALID_PARAMETER; };
    let binding = match crate::nt_reserve::bind_apc_reserve(&table, reserve) { Ok(binding) => binding, Err(status) => return status };
    let target = match resolve_thread_target(&cur, thread, &table, THREAD_SET_CONTEXT) {
        Ok(target) => target, Err(status) => return status,
    };
    if target.nt_native_thread.lock().system_thread() { return STATUS_ACCESS_DENIED; } // `31n§2`
    if sched::nt_apc::validate_queue_flags(flags).is_err() { return STATUS_NOT_SUPPORTED; }
    if routine == 0 { return STATUS_INVALID_PARAMETER; }
    if let Err(status) = crate::nt_thread_lifecycle::apc_target(target.nt_termination.is_complete()) { return status; }
    let apc = sched::nt_apc::Apc { routine, argument1, argument2, argument3, flags };
    let queued = match binding {
        Some(binding) => target.nt_apc_queue.push_reserved(apc, binding),
        None => target.nt_apc_queue.push(apc),
    };
    if queued.is_err() { return STATUS_NO_MEMORY; }
    // Queueing an APC is also a scheduler wakeup event for an alertable
    // target. Delivery itself belongs to the architecture-specific
    // user-return path and consumes the retained record there.
    sched::live::wake_if_sleeping(&target);
    STATUS_SUCCESS
}
