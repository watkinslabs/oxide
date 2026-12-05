//! `NtQueueApcThread` / `NtQueueApcThreadEx2`: queue a user APC to a thread.

#![cfg(target_os = "oxide-kernel")]

use syscall::nt::{NtCall, NtService};

use crate::nt_dispatch::{resolve_thread_target, stack_argument, STATUS_INVALID_PARAMETER, STATUS_NO_MEMORY};

const STATUS_SUCCESS: u64 = 0;
const STATUS_ACCESS_DENIED: u64 = 0xc000_0022;
const STATUS_NOT_SUPPORTED: u64 = 0xc000_00bb;
const THREAD_SET_CONTEXT: u32 = crate::nt_access::THREAD_SET_CONTEXT;

/// The queueing services, `None` for any other. # C: O(1)
pub(crate) fn dispatch(call: NtCall) -> Option<u64> {
    if !matches!(call.service, NtService::NtQueueApcThread | NtService::NtQueueApcThreadEx2) { return None; }
    Some(queue(call))
}

/// # C: O(1) plus one wake
fn queue(call: NtCall) -> u64 {
    let Some(cur) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
    if !cur.is_nt_personality() { return STATUS_INVALID_PARAMETER; }
    let table = cur.thread_group.nt_handles();
    let (thread, routine, argument1, argument2, argument3, flags) =
        if call.service == NtService::NtQueueApcThread {
            (call.args.a0, call.args.a1, call.args.a2, call.args.a3, call.args.a4, 0)
        } else {
            // NtQueueApcThreadEx2(ThreadHandle, ReserveHandle, ApcFlags,
            // ApcRoutine, ApcArgument1, ApcArgument2, ApcArgument3).
            // The seventh word is read only after the tagged entry has
            // selected the NT path and the first six words are present.
            let Some(argument3) = stack_argument(6) else { return STATUS_INVALID_PARAMETER; };
            // No native reserve-object owner exists yet. An arbitrary
            // live handle must not be accepted as an APC reserve object.
            if call.args.a1 != 0 { return STATUS_NOT_SUPPORTED; }
            (call.args.a0, call.args.a3, call.args.a4, call.args.a5, argument3, call.args.a2 as u32)
        };
    if call.service == NtService::NtQueueApcThreadEx2 {
        match sched::nt_apc::validate_queue_flags(flags) {
            Ok(()) => {}
            Err(sched::nt_apc::QueueFlagsError::Unknown) => return STATUS_INVALID_PARAMETER,
            Err(sched::nt_apc::QueueFlagsError::CallbackDataContext) => return STATUS_NOT_SUPPORTED,
        }
    }
    if routine == 0 { return STATUS_INVALID_PARAMETER; }
    let target = match resolve_thread_target(&cur, thread, &table, THREAD_SET_CONTEXT) {
        Ok(target) => target, Err(status) => return status,
    };
    if target.nt_native_thread.lock().system_thread() { return STATUS_ACCESS_DENIED; } // `31n§2`
    if let Err(status) = crate::nt_thread_lifecycle::apc_target(target.nt_termination.is_complete()) { return status; }
    let apc = sched::nt_apc::Apc { routine, argument1, argument2, argument3, flags };
    if target.nt_apc_queue.push(apc).is_err() { return STATUS_NO_MEMORY; }
    // Queueing an APC is also a scheduler wakeup event for an alertable
    // target. Delivery itself belongs to the architecture-specific
    // user-return path and consumes the retained record there.
    sched::live::wake_if_sleeping(&target);
    return STATUS_SUCCESS;

}
