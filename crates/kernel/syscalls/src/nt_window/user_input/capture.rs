//! Capture, hot keys and thread input attachment for the calling NT process.
use ipc::win32_window::{AttachError, Hotkey, HotkeyError, WindowId};
use super::super::owner::{current_tid, with_state, with_state_mut};
use super::super::valid_window;

/// Optional window argument: zero names no window, and a value outside the
/// handle range is refused. # C: O(1)
fn optional_window(hwnd: u64) -> Option<Option<WindowId>> {
    if hwnd == 0 { return Some(None); }
    valid_window(hwnd).map(Some)
}

/// # C: O(N_nt_processes + N_windows + N_queues)
/// # Sleeps: yes (WM_CAPTURECHANGED to the previous window)
pub(crate) fn set_capture_for_current(hwnd: u64, flags: u32) -> Option<u64> {
    let window = optional_window(hwnd)?;
    let previous = change_capture_for_current(window, flags)?;
    let answer = Some(previous.map_or(0, |id| id.raw() as u64));
    super::super::position::dropdown_trace::capture(hwnd, answer);
    answer
}

/// # C: O(N_nt_processes + N_windows); # Sleeps: yes
pub(crate) fn release_capture_for_current() -> bool {
    let done = change_capture_for_current(None, 0).is_some();
    super::super::position::dropdown_trace::release_capture(done);
    done
}

/// Install or clear the calling thread's capture, then send WM_CAPTURECHANGED
/// to the window that held it, outside the state. `None` when refused.
/// # C: O(N_nt_processes + N_windows) plus the procedure; # Sleeps: yes
pub(crate) fn change_capture_for_current(window: Option<WindowId>, flags: u32) -> Option<Option<WindowId>> {
    let tid = current_tid()?;
    let previous = with_state_mut(|state| state.set_capture_window(tid, window, flags).ok())??;
    if let Some((old, lparam)) = ipc::win32_window::capture_changed(previous, window) {
        let _ = crate::nt_window::send::send_for_current(u64::from(old.raw()), ipc::win32_window::WM_CAPTURECHANGED, 0, lparam as u64);
    }
    Some(previous)
}

/// # C: O(N_nt_processes)
#[allow(dead_code)] // KI-0673
pub(crate) fn capture_window_for_current() -> u64 {
    with_state(|state| state.capture_window().map_or(0, |id| id.raw() as u64)).unwrap_or(0)
}

/// # C: O(N_nt_processes + N_windows + N_hotkeys)
pub(crate) fn register_hotkey_for_current(hwnd: u64, id: i32, modifiers: u32, vkey: u32) -> Result<Option<Hotkey>, HotkeyError> {
    let window = optional_window(hwnd).ok_or(HotkeyError::NoSuchWindow)?;
    let tid = current_tid().ok_or(HotkeyError::NoSuchWindow)?;
    with_state_mut(|state| state.register_hotkey(tid, window, id, modifiers, vkey)).ok_or(HotkeyError::NoSuchWindow)?
}

/// # C: O(N_nt_processes + N_windows + N_hotkeys)
pub(crate) fn unregister_hotkey_for_current(hwnd: u64, id: i32) -> Result<Hotkey, HotkeyError> {
    let window = optional_window(hwnd).ok_or(HotkeyError::NoSuchWindow)?;
    let tid = current_tid().ok_or(HotkeyError::NoSuchWindow)?;
    with_state_mut(|state| state.unregister_hotkey(tid, window, id)).ok_or(HotkeyError::NotRegistered)?
}

/// # C: O(N_nt_processes + N_queues)
pub(crate) fn attach_thread_input_for_current(from: u64, to: u64, attach: bool) -> Result<(), AttachError> {
    with_state_mut(|state| state.attach_thread_input(from, to, attach)).unwrap_or(Err(AttachError::InvalidParameter))
}
