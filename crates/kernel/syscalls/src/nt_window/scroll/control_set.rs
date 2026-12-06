//! Scrollbar control setters: range, position, arrows and SCROLLINFO, each
//! applied to the control's own state and redrawn through its drawing callback.
use alloc::sync::Arc;
use ipc::win32_window::{ScrollInfo, ScrollOutcome, WindowId, SB_CTL};
use crate::nt_window::{send, GUI};
use super::proc_abi::*;

fn with_control<R>(hwnd: u64, f: impl FnOnce(&mut ipc::win32_window::WindowManager, WindowId) -> R) -> Option<R> {
    let cur = sched::live::current().filter(|cur| cur.is_nt_personality())?;
    let window = u32::try_from(hwnd).ok().and_then(WindowId::from_raw)?;
    let mut entries = GUI.lock();
    let entry = entries.iter_mut().find(|entry| entry.group.ptr_eq(&Arc::downgrade(&cur.thread_group)))?;
    let value = Some(f(&mut entry.windows.lock(), window));
    value
}

/// SBM_SETRANGE/SBM_SETRANGEREDRAW: store the endpoints as given.
/// # C: O(processes + windows) plus the redraw; # Sleeps: when redrawn
pub(crate) fn set_range(hwnd: u64, min: u64, max: u64, redraw: bool) -> u64 {
    let Some(Ok((old, new))) = with_control(hwnd, |state, window| {
        let old = state.scroll_control_state(window)?.pos;
        state.set_scroll_control_range(window, min as i32, max as i32)?;
        state.scroll_control_state(window).map(|now| (old, now.pos))
    }) else { return 0; };
    if redraw { let _ = super::control_refresh::for_current(hwnd, true, true, 0); }
    range_result(old, new)
}

/// SBM_SETPOS: SetScrollInfo on the control, which is the control's own
/// SBM_SETSCROLLINFO carrying a record the send owns. # C: as the send; # Sleeps: yes
pub(crate) fn set_pos(hwnd: u64, pos: u64, redraw: u64) -> u64 {
    let bytes = super::encode_scroll_info(set_pos_info(pos));
    let mut record = [0u8; crate::nt_window::send::RECORD_BYTES];
    record[..bytes.len()].copy_from_slice(&bytes);
    send::send_record_current(hwnd, SBM_SETSCROLLINFO, redraw, record).unwrap_or(0)
}

/// SBM_SETSCROLLINFO: apply the caller's record, match the window's enabled
/// state to the arrows a redraw settles, redraw, then announce the change.
/// # C: O(processes + windows) plus the owners; # Sleeps: yes
pub(crate) fn set_info(hwnd: u64, pointer: u64, redraw: bool) -> u64 {
    let Some(info) = read_info(pointer) else { return 0; };
    let Some(Ok((outcome, visible, flags))) = with_control(hwnd, |state, window| -> Result<(ScrollOutcome, bool, u32), ipc::win32_window::ScrollError> {
        let outcome = state.set_scroll_control_info(window, info, redraw)?;
        Ok((outcome, state.is_window_visible(window), state.scroll_control_state(window)?.flags))
    }) else { return 0; };
    if let Some(enabled) = control_enable(info.mask, redraw, visible, flags) { let _ = crate::nt_window::enable_window_for_current(hwnd, enabled); }
    let action = outcome.action;
    if redraw { let _ = super::control_refresh::for_current(hwnd, true, true, 0); }
    else if action.enable_arrows || action.disable_arrows { let _ = super::control_refresh::for_current(hwnd, true, false, 0); }
    if redraw { value_changed(hwnd); }
    outcome.result as i64 as u64
}

fn read_info(pointer: u64) -> Option<ScrollInfo> {
    if pointer == 0 { return None; }
    let mut bytes = [0u8; ipc::win32_window::SCROLLINFO_BYTES];
    let size = uaccess::get_user_u32(pointer).ok()? as usize;
    if size != 24 && size != bytes.len() { return None; }
    uaccess::copy_from_user(&mut bytes[..size], pointer).ok()?;
    let info = super::decode_scroll_info(bytes);
    info.valid().then_some(info)
}

fn value_changed(hwnd: u64) { crate::nt_wine_window::hook_raw::kernel::notify_object_event(EVENT_OBJECT_VALUECHANGE, hwnd, super::bar_raw::OBJID_CLIENT); }

/// The arrows request a scrollbar control answers as EnableScrollBar(SB_CTL).
/// # C: as the enable owner; # Sleeps: yes
pub(crate) fn enable_arrows(hwnd: u64, flags: u64) -> u64 { super::bar_live::enable(hwnd, SB_CTL, super::bar_raw::enable_flags(flags as u32)) }
