//! Raw Wine callback and message-loop entry points.

use super::*;
/// Message-call traces one boot emits before the marker goes quiet.
#[cfg(feature = "debug-wintrace")]
const MESSAGE_CALL_TRACES: u32 = 64;

/// Deliver one MSG through the registered window procedure.
/// # C: O(1) plus bounded usercopy
pub(super) fn dispatch_message(pointer: u64) -> u64 {
    let Ok(hwnd) = uaccess::get_user_u64(pointer) else { return STATUS_INVALID_PARAMETER; };
    let Some(message_address) = message_field(pointer, 8) else { return STATUS_INVALID_PARAMETER; };
    let Some(wparam_address) = message_field(pointer, 16) else { return STATUS_INVALID_PARAMETER; };
    let Some(lparam_address) = message_field(pointer, 24) else { return STATUS_INVALID_PARAMETER; };
    let Ok(message) = uaccess::get_user_u32(message_address) else { return STATUS_INVALID_PARAMETER; };
    let Ok(wparam) = uaccess::get_user_u64(wparam_address) else { return STATUS_INVALID_PARAMETER; };
    let Ok(lparam) = uaccess::get_user_u64(lparam_address) else { return STATUS_INVALID_PARAMETER; };
    // Every DispatchMessage, not only the ones that fail. A message retrieved
    // by the loop but never dispatched leaves no trace at all otherwise, and
    // that is indistinguishable from one dispatched and ignored.
    #[cfg(feature = "debug-wintrace")] {
        klog::write_raw(b"[WINDOWS-DISPATCH] hwnd=");
        klog::write_hex_u64(hwnd);
        klog::write_raw(b" msg=");
        klog::write_hex_u64(message as u64);
        klog::write_raw(b"\n");
    }
    dispatch_retrieved(hwnd, message, wparam, lparam)
}

/// DispatchMessage of one retrieved message, the ordinal's and every kernel
/// modal loop's: a timer procedure, the system timers the window manager
/// owns, else the window procedure. # C: O(processes + windows) plus the procedure; # Sleeps: yes
pub(crate) fn dispatch_retrieved(hwnd: u64, message: u32, wparam: u64, lparam: u64) -> u64 {
    if !ipc::win32_window::dispatches_to_window_proc(message) { return STATUS_SUCCESS; }
    if message == ipc::win32_window::WM_SYSTIMER {
        if let Some(result) = super::input_raw::kernel::dispatch_system_timer(hwnd, wparam) { return result; }
    }
    if message == WM_TIMER as u32 && lparam != 0 {
        let tick_ms = timekeeper::monotonic_ns().saturating_div(1_000_000);
        return crate::nt_window::winproc::call_timer_proc(hwnd, lparam, wparam, tick_ms);
    }
    match crate::nt_window::winproc::dispatch_message(hwnd, message, wparam, lparam) {
        Some(result) => result,
        None => {
            // An unknown window and another thread's window differ only in
            // the error the reference leaves behind; both answer 0.
            klog::write_raw(b"[WINDOWS-DISPATCH-DROP] reason=not-this-thread hwnd=");
            klog::write_hex_u64(hwnd);
            klog::write_raw(b" msg=");
            klog::write_hex_u64(message as u64);
            klog::write_raw(b"\n");
            0
        }
    }
}

/// Which callback type DispatchMessage arrives with decides whether the window
/// procedure is ever entered. Bounded: every console line costs milliseconds of
/// serial time, and an unbounded per-message trace starves the pump it watches.
#[cfg_attr(not(feature = "debug-wintrace"), allow(unused_variables))]
fn trace_message_call(hwnd: u64, message: u64, callback_type: u64) {
    #[cfg(feature = "debug-wintrace")] {
        use core::sync::atomic::{AtomicU32, Ordering};
        static BUDGET: AtomicU32 = AtomicU32::new(0);
        if BUDGET.fetch_add(1, Ordering::Relaxed) >= MESSAGE_CALL_TRACES { return; }
        klog::write_raw(b"[WINDOWS-MESSAGE-CALL] hwnd="); klog::write_hex_u64(hwnd);
        klog::write_raw(b" msg="); klog::write_hex_u64(message);
        klog::write_raw(b" type="); klog::write_hex_u64(callback_type);
        klog::write_raw(b"\n");
    }
}

/// Execute a raw NtUserMessageCall using its Wine callback selector.
/// # C: O(1) plus bounded usercopy
pub(super) fn message_call(a: &[u64; 17]) -> u64 {
    let result = message_call_inner(a);
    crate::nt_window::position::dropdown_trace::walk(b"walk-call", a[0], a[1], a[3], result);
    result
}

fn message_call_inner(a: &[u64; 17]) -> u64 {
    let Some((callback_type, ansi)) = crate::nt_message_call_abi::tail(a[5], |index| a.get(index).copied()) else { return STATUS_INVALID_PARAMETER; };
    let mut callback_type = callback_type as u64;
    trace_message_call(a[0], a[1], callback_type);
    let hwnd = a[0];
    let message = a[1];
    let wparam = a[2];
    let lparam = a[3];
    if let Some(result) = super::message_send::prepare_current(hwnd, message as u32, wparam, lparam, a[4], ansi, callback_type) { return result; }
    if callback_type == crate::nt_message_params::SEND_MESSAGE { return crate::nt_window::send::send_for_current(hwnd, message as u32, wparam, lparam); }
    if callback_type == WINE_POPUP_MENU_WND_PROC {
        return crate::nt_window::menu_raw::popup_menu_window_proc(hwnd, message as u32, wparam, lparam, ansi);
    }
    if callback_type == crate::nt_window::scroll::proc_abi::WNDPROC_SELECTOR {
        if let Some(result) = crate::nt_window::scroll::control_proc::for_current(hwnd, message as u32, wparam, lparam) { return result; }
        callback_type = WINE_DEF_WINDOW_PROC;
    }
    if callback_type == WINE_DEF_WINDOW_PROC {
        return crate::nt_window::def_window_proc_for_current(hwnd, message as u32, wparam, lparam as i64, ansi);
    }
    if callback_type == WINE_DESKTOP_WINDOW_PROC {
        return crate::nt_window::desktop::procedure::for_current(hwnd, message as u32, wparam, lparam, ansi);
    }
    if callback_type != WINE_CALL_WINDOW_PROC { return STATUS_NOT_IMPLEMENTED; }
    super::initialize_window_proc_params(a[4], hwnd, message, wparam, lparam,
                                         ansi as u64)
}
