//! Retrieval-time servicing of sent work (`31fd`).
use super::*;
use crate::nt_retrieval_policy as policy;

/// Run every send queued for this thread (another thread's position and the
/// display's geometry among them) before the retrieval looks at its queue.
/// Each runs to completion here.
/// # C: O(N_sends) plus the procedures; # Sleeps: yes
pub(super) fn pump() { while send::pump_current() {} }

pub(crate) fn retrieve_raw(call: NtCall) -> u64 {
    // The milestone is the thread reaching its message loop. A window shown
    // with nothing posted leaves GetMessage waiting, so the marker cannot
    // depend on a message arriving.
    if call.service == nt::NtService::GetMessage { crate::nt_milestone::message_get(); }
    let status = dispatch::dispatch(call).unwrap_or(STATUS_INVALID_PARAMETER);
    raw_result(call, status)
}

fn raw_result(call: NtCall, status: u64) -> u64 {
    let get = call.service == nt::NtService::GetMessage;
    let message = if get && status == STATUS_SUCCESS {
        call.args.a0.checked_add(8).and_then(|address| uaccess::get_user_u32(address).ok())
    } else { None };
    let result = policy::raw_result(get, status, message);
    // A peek that finds nothing is a thread that has drained its input, which
    // is the state an input-idle wait on this process waits for.
    if !get && result == 0 { drag::mark_idle_for_current(); }
    result
}
