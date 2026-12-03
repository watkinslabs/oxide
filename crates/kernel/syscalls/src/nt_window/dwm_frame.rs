//! DwmExtendFrameIntoClientArea's kernel edge (`31gd§Extended frame`): store
//! the margins on the window record, then hand the display the band they
//! extend over the window surface. The band itself is the window record's
//! decision (`ipc::win32_window::extended_frame`).
use ipc::win32_window::DwmMargins;
use super::owner::with_state_mut;
use super::{STATUS_INVALID_HANDLE, STATUS_SUCCESS};

/// # C: O(N_windows) + ACK; # Sleeps: yes
pub(crate) fn extend_for_current(hwnd: u64, left: i32, right: i32, top: i32, bottom: i32) -> u64 {
    let Some(id) = super::valid_window(hwnd) else { return STATUS_INVALID_HANDLE; };
    let stored = with_state_mut(|state| state.set_dwm_margins(id, DwmMargins { left, right, top, bottom }).is_ok()).unwrap_or(false);
    if !stored { return STATUS_INVALID_HANDLE; }
    // The margins are the window's whether or not a display holds it; a
    // display that does not yet is handed the band when it creates it.
    let _ = super::bridge::publish_extended_frame_current(hwnd);
    STATUS_SUCCESS
}
