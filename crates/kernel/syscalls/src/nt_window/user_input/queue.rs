//! Queue wake bits, thread-state classes and mouse tracking for the calling
//! thread.
use ipc::win32_window::{MouseTracking, ThreadState, WindowId};
use super::super::owner::{current_tid, with_state, with_state_mut, with_state_waking};

/// Answer one thread-state class. The default IME window class answers zero
/// because no thread owns one until an IME window is created; the foreground
/// class answers zero, as an unsupported class does. # C: O(N_nt_processes)
pub(crate) fn thread_state_for_current(class: ThreadState) -> u64 {
    let Some(tid) = current_tid() else { return 0; };
    match class {
        // The input context and the received send live beside the window
        // manager on the same process record, not inside it.
        ThreadState::DefaultInputContext => super::super::imc::default_input_context_for_current(),
        ThreadState::InSendMessage => super::super::owner::with_entry(
            |entry| ipc::win32_window::receive_flags(entry.sent.received_send(tid)) as u64).unwrap_or(0),
        _ => with_state(|state| match class {
            ThreadState::FocusWindow => state.focused().map_or(0, |id| id.raw() as u64),
            ThreadState::ActiveWindow => state.active_window().map_or(0, |id| id.raw() as u64),
            ThreadState::CaptureWindow => state.capture_window().map_or(0, |id| id.raw() as u64),
            ThreadState::InputState => state.input_state(tid) as u64,
            ThreadState::Cursor => state.current_cursor(),
            ThreadState::MessageTime => state.message_time(tid) as u64,
            ThreadState::ExtraInfo => state.message_extra(tid) as u64,
            _ => 0,
        }).unwrap_or(0),
    }
}

/// # C: O(N_nt_processes + N_threads)
pub(crate) fn mouse_tracking_for_current() -> Option<MouseTracking> {
    let tid = current_tid()?;
    with_state(|state| state.mouse_tracking(tid))
}

/// One TrackMouseEvent request (not a query) of the calling thread.
/// # C: O(N_nt_processes + N_threads + N_windows)
pub(crate) fn track_mouse_request_for_current(window: WindowId, flags: u32, hover: u32, system_hover: u32)
    -> Option<ipc::win32_window::TrackRequest> {
    let tid = current_tid()?;
    with_state_mut(|state| state.track_mouse_request(tid, window, flags, hover, system_hover))
}

/// One hover-timer tick on `window` for the calling thread.
/// # C: O(N_nt_processes + N_threads + N_windows)
pub(crate) fn mouse_tracking_tick_for_current(window: WindowId, hover: (i32, i32)) -> Option<ipc::win32_window::TrackTick> {
    let tid = current_tid()?;
    with_state_mut(|state| {
        const SM_SWAPBUTTON: i32 = 23;
        let swapped = ipc::win32_gdi::system_metric_default(SM_SWAPBUTTON).unwrap_or(0) != 0;
        let keys = ipc::win32_window::mouse_track::mouse_keys(&state.async_keyboard_state(), swapped);
        state.mouse_tracking_tick(tid, window, hover, keys)
    })
}

/// Whether one window belongs to the calling thread. # C: O(N_nt_processes + N_windows)
pub(crate) fn window_is_current_thread(id: WindowId) -> Option<bool> {
    let tid = current_tid()?;
    with_state(|state| state.get(id).map(|record| record.owner_tid == tid))?
}

/// Post one message to a window, routed to the process owning its handle
/// (`31fl§6`): a window of another process on the desktop — the desktop
/// process's desktop window included — receives it on its own thread's queue.
/// # C: O(N_nt_processes + N_windows + N_queues)
pub(crate) fn post_message_for_current(hwnd: u64, message: u32, wparam: u64, lparam: i64) -> bool {
    let Some(id) = super::super::valid_window(hwnd) else { return false; };
    if current_tid().is_none() { return false; }
    super::super::owner::post_to_owner(id, ipc::win32_window::WinMessage { hwnd: Some(id), message, wparam, lparam })
}

/// Post one message to a window from the kernel itself, with no calling
/// thread: the socket server's message-select notifications. # C: O(N_nt_processes + N_windows + N_queues)
pub(crate) fn post_message_from_kernel(hwnd: u64, message: u32, wparam: u64, lparam: i64) -> bool {
    let Some(id) = super::super::valid_window(hwnd) else { return false; };
    super::super::owner::post_to_owner(id, ipc::win32_window::WinMessage { hwnd: Some(id), message, wparam, lparam })
}

/// Arm one system timer on a window of the calling process. # C: O(N_timers)
pub(crate) fn set_system_timer_for_current(hwnd: u64, id: u64, timeout_ms: u32) -> bool {
    let Some(window) = super::super::valid_window(hwnd) else { return false; };
    let Some(tid) = current_tid() else { return false; };
    with_state_mut(|state| state.set_timer(tid, Some(window), ipc::win32_window::WM_SYSTIMER, id, timeout_ms, 0, timekeeper::monotonic_ns()).is_ok()).unwrap_or(false)
}

/// # C: O(N_timers)
pub(crate) fn kill_system_timer_for_current(hwnd: u64, id: u64) -> bool {
    let Some(window) = super::super::valid_window(hwnd) else { return false; };
    let Some(tid) = current_tid() else { return false; };
    with_state_mut(|state| state.kill_timer(tid, Some(window), ipc::win32_window::WM_SYSTIMER, id)).unwrap_or(false)
}

/// Inject one pointer transition through the canonical hardware path.
/// # C: O(N_windows + N_queues)
pub(crate) fn inject_mouse_for_current(ev_type: u16, code: u16, value: i32) -> bool {
    super::super::raw_dispatch::inject_mouse_for_current(ev_type, code, value)
}

/// Inject one key transition on the focused window. # C: O(N_windows + N_queues)
pub(crate) fn inject_key_for_current(vkey: u16, pressed: bool) -> bool {
    with_state_waking(|state| state.post_focused_key(vkey, pressed, false).is_ok()).unwrap_or(false)
}

/// Window handle validation shared with the raw entry. # C: O(1)
pub(crate) fn window_id(hwnd: u64) -> Option<ipc::win32_window::WindowId> { super::super::valid_window(hwnd) }

/// Packed position of the message the calling thread last read. # C: O(N_nt_processes + N_queues)
pub(crate) fn message_pos_for_current() -> u32 {
    let Some(tid) = current_tid() else { return 0; };
    with_state(|state| state.message_pos(tid)).unwrap_or(0)
}

/// Time and screen point of the message the calling thread last read.
/// # C: O(N_nt_processes + N_queues)
pub(crate) fn message_stamp_for_current() -> ipc::win32_window::MessageStamp {
    let Some(tid) = current_tid() else { return ipc::win32_window::MessageStamp::default(); };
    with_state(|state| state.message_stamp(tid)).unwrap_or_default()
}

/// Replace the calling thread's message extra information and report what it
/// replaced. # C: O(N_nt_processes + N_queues)
pub(crate) fn set_message_extra_for_current(extra: i64) -> i64 {
    let Some(tid) = current_tid() else { return 0; };
    with_state_mut(|state| state.set_message_extra(tid, extra)).unwrap_or(0)
}

/// Type of one pointer the calling thread has seen. # C: O(N_nt_processes + N_queues + N_pointers)
pub(crate) fn pointer_type_for_current(id: u32) -> Option<u32> {
    let tid = current_tid()?;
    with_state(|state| state.pointer_type(tid, id))?
}

/// Record of one pointer the calling thread has seen. # C: O(N_nt_processes + N_queues + N_pointers)
pub(crate) fn pointer_info_for_current(id: u32) -> Option<ipc::win32_window::PointerInfo> {
    let tid = current_tid()?;
    with_state(|state| state.pointer_info(tid, id))?
}
