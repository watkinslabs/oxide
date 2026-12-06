//! The message call's client send flavours (`NtUserMessageCall`): plain,
//! timeout, notify and broadcast sends, through the one send owner (`live.rs`).
use alloc::vec::Vec;
use super::policy::{self, Wait};
use super::{notify_any, send_message_current, send_timeout_current, Failed};

/// The work of one client send flavour; `None` for any other selector.
/// `params` is the flavour's client record (timeout and callback flavours).
/// # C: O(sends + windows + record), times the windows of a broadcast; # Sleeps: yes
/// # Ctx: NT syscall work fn, no GUI lock held
pub(crate) fn message_call(hwnd: u64, message: u32, wparam: u64, lparam: u64, params: u64, ansi: bool, selector: u64) -> Option<u64> {
    Some(match selector {
        policy::SEND_MESSAGE => {
            if policy::is_broadcast(hwnd) { broadcast(message, wparam, lparam, ansi, Wait::default(), false); return Some(0); }
            match send_message_current(hwnd, message, wparam, lparam, ansi) {
                Ok(result) => result,
                Err(()) => { error_for(hwnd, Failed::Refused); 0 }
            }
        }
        policy::SEND_MESSAGE_TIMEOUT => {
            let mut record = [0u8; policy::TIMEOUT_PARAMS_BYTES];
            if params == 0 || uaccess::copy_from_user(&mut record, params).is_err() { return Some(0); }
            let flags = u32::from_le_bytes(record[..4].try_into().expect("four bytes"));
            let timeout = u32::from_le_bytes(record[4..].try_into().expect("four bytes"));
            let wait = policy::timeout_wait(flags, timeout, timekeeper::monotonic_ns());
            let (ok, result) = if policy::is_broadcast(hwnd) { broadcast(message, wparam, lparam, ansi, wait, false); (true, 1) }
                else { match send_timeout_current(hwnd, message, wparam, lparam, ansi, wait) {
                    Ok(result) => (true, result),
                    Err(failed) => { error_for(hwnd, failed); (false, 0) }
                } };
            let _ = uaccess::put_user_u64(params.saturating_add(policy::TIMEOUT_RESULT_OFFSET), ok as u64);
            result
        }
        policy::SEND_NOTIFY_MESSAGE => {
            if crate::nt_wine_window::queue_raw::pointer::is_pointer_message(message, wparam) {
                crate::nt_window::report_last_error(policy::ERROR_MESSAGE_SYNC_ONLY); return Some(0);
            }
            if policy::is_broadcast(hwnd) { broadcast(message, wparam, lparam, ansi, Wait::default(), true); return Some(1); }
            u64::from(notify(hwnd, message, wparam, lparam, ansi))
        }
        _ => return None,
    })
}

/// SendNotifyMessage: the calling thread's own window runs at once, any other
/// thread's takes the work without the caller waiting. # Sleeps: own window only
fn notify(hwnd: u64, message: u32, wparam: u64, lparam: u64, ansi: bool) -> bool {
    let own = crate::nt_window::window_call_context_current(hwnd).map(|(_, same_thread)| same_thread);
    match own {
        None => { crate::nt_window::report_last_error(policy::ERROR_INVALID_WINDOW_HANDLE); false }
        Some(true) => { let _ = send_message_current(hwnd, message, wparam, lparam, ansi); true }
        Some(false) => notify_any(hwnd, message, wparam, lparam),
    }
}

/// A send to every top-level window of the caller's desktop that is not a
/// pure child, each as the flavour says; application-private messages reach
/// none. # Sleeps: yes
fn broadcast(message: u32, wparam: u64, lparam: u64, ansi: bool, wait: Wait, notify_only: bool) {
    if !policy::broadcastable(message) { return; }
    for hwnd in broadcast_list_current() {
        if notify_only { let _ = notify(hwnd, message, wparam, lparam, ansi); }
        else { let _ = send_timeout_current(hwnd, message, wparam, lparam, ansi, wait); }
    }
}

/// The windows a broadcast from the calling thread reaches: the top-level
/// windows of its desktop that are not pure children, top first.
/// # C: O(N_windows)
pub(crate) fn broadcast_list_current() -> Vec<u64> {
    crate::nt_window::access::with_state(|state| state.siblings_top_first(None).into_iter()
        .filter(|window| state.get(*window).is_some_and(|record| policy::broadcast_reaches(record.style)))
        .map(|window| u64::from(window.raw())).collect()).unwrap_or_default()
}

/// The last error a failed send leaves. # C: O(processes + windows)
fn error_for(hwnd: u64, failed: Failed) {
    let error = match failed {
        Failed::Timeout => policy::ERROR_TIMEOUT,
        Failed::Refused if crate::nt_window::window_call_context_current(hwnd).is_none() => policy::ERROR_INVALID_WINDOW_HANDLE,
        Failed::Refused => return,
    };
    crate::nt_window::report_last_error(error);
}
