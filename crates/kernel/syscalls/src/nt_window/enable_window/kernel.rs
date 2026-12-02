//! Live EnableWindow host: sends enter their window procedure synchronously,
//! and the WS_DISABLED edit is the window manager's under its own lock.
use super::policy::{self, EnableHost};
use super::super::{access, send, valid_window};
use ipc::win32_window::EnableOutcome;

struct Live;

impl EnableHost for Live {
    fn send(&mut self, hwnd: u64, message: u32, wparam: u64, lparam: u64) { let _ = send::send_for_current(hwnd, message, wparam, lparam); }
    fn commit(&mut self, hwnd: u64, enable: bool) -> Option<EnableOutcome> {
        let window = valid_window(hwnd)?;
        access::with_state_mut(|state| state.enable_window(window, enable))?.ok()
    }
    fn win_event(&mut self, event: u32, hwnd: u64) { crate::nt_wine_window::hook_raw::kernel::notify_window_event(event, hwnd); }
}

/// EnableWindow for the calling process. # C: O(N_processes + N_windows) plus the sends; # Sleeps: yes
pub(crate) fn enable_for_current(hwnd: u64, enable: bool) -> Option<EnableOutcome> {
    valid_window(hwnd)?;
    policy::enable(&mut Live, hwnd, enable)
}
