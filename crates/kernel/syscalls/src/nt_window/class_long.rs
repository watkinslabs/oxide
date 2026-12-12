//! Per-process class-long and cursor access. Every decision lives in the
//! canonical class owner; this module only resolves the calling process.
use super::*;
use ipc::win32_window::LongPtrError;
use super::owner::{with_state, with_state_mut};

/// As a caller of one flavour. # C: O(processes + windows + classes)
pub(crate) fn class_long_for_current(hwnd: u64, offset: i32, width: usize, ansi: bool) -> Result<u64, LongPtrError> {
    let Some(id) = valid_window(hwnd) else { return Err(LongPtrError::InvalidWindow); };
    with_state(|state| state.class_long_as(id, offset, width, ansi)).unwrap_or(Err(LongPtrError::InvalidWindow))
}

/// Exchange the client menu-name handle of a window the calling process owns.
/// # C: O(processes + windows + classes)
pub(crate) fn exchange_class_menu_name_for_current(hwnd: u64, menu_name: u64) -> Result<u64, LongPtrError> {
    let Some(id) = valid_window(hwnd) else { return Err(LongPtrError::InvalidWindow); };
    with_state_mut(|state| state.exchange_class_menu_name(id, menu_name)).unwrap_or(Err(LongPtrError::InvalidWindow))
}

/// As a caller of one flavour. # C: O(processes + windows + classes)
/// A change to either class icon replaces the small icon the class derived
/// from its large one; the derivation calls back into the client, so it runs
/// outside the GUI state. # Sleeps: yes (icon derivation)
pub(crate) fn set_class_long_for_current(hwnd: u64, offset: i32, value: u64, width: usize, ansi: bool) -> Result<u64, LongPtrError> {
    use ipc::win32_window::{GCLP_HICON, GCLP_HICONSM};
    let Some(id) = valid_window(hwnd) else { return Err(LongPtrError::InvalidWindow); };
    let previous = with_state_mut(|state| state.set_class_long_as(id, offset, value, width, ansi)).unwrap_or(Err(LongPtrError::InvalidWindow))?;
    if offset == GCLP_HICON || offset == GCLP_HICONSM {
        let Some(Ok((retired, source))) = with_state_mut(|state| state.retire_internal_icon(id)) else { return Ok(previous); };
        if retired != 0 { let _ = crate::nt_window::user_input::destroy_cursor_for_current(retired); }
        let derived = crate::nt_window::user_input::derive_small_icon_for_current(source);
        if derived != 0 {
            let displaced = with_state_mut(|state| state.set_internal_icon(id, derived)).and_then(Result::ok).unwrap_or(derived);
            if displaced != 0 { let _ = crate::nt_window::user_input::destroy_cursor_for_current(displaced); }
        }
    }
    Ok(previous)
}

/// Class cursor of a window the calling process owns. # C: O(processes + windows + classes)
pub(crate) fn class_cursor_for_current(hwnd: u64) -> Option<u64> {
    let id = valid_window(hwnd)?;
    with_state(|state| state.class_cursor(id)).flatten()
}

/// Load one shared OEM cursor into the calling process. # C: O(processes + cursors)
pub(crate) fn shared_oem_cursor_for_current(id: u32) -> Option<u64> {
    with_state_mut(|state| state.shared_oem_cursor(id).ok()).flatten()
}

/// # C: O(processes + cursors)
pub(crate) fn set_current_cursor_for_current(handle: u64) -> Option<u64> {
    with_state_mut(|state| state.set_current_cursor(handle).ok()).flatten()
}

/// # C: O(processes)
pub(crate) fn current_cursor_for_current() -> Option<u64> { with_state(|state| state.selected_cursor()) }
