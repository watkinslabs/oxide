//! Live scrollbar visibility, arrow enabling and accessibility snapshot.
use crate::nt_window::{send, GUI};
use super::bar_raw::*;
use super::{sink, ScrollActionSink};
use alloc::sync::Arc;
use ipc::win32_window::{SB_CTL, SB_HORZ, SB_VERT};

const SW_HIDE: u32 = 0;
const SW_SHOW: u32 = 5;

/// Route one scrollbar ordinal. # C: O(1) plus the arm's own cost; # Sleeps: yes
pub(crate) fn route(ordinal: u64, args: [u64; 4]) -> Option<u64> {
    match ordinal {
        SHOW_SCROLL_BAR => Some(show(args[0], args[1] as i32, args[2] != 0)),
        ENABLE_SCROLL_BAR => Some(enable(args[0], args[1] as i32, enable_flags(args[2] as u32))),
        GET_SCROLL_BAR_INFO => Some(info(args[0], args[1] as i32, args[2])),
        _ => None,
    }
}

fn show_window(hwnd: u64, visible: bool) {
    let _ = crate::nt_window::show_window::show_for_current(hwnd, if visible { SW_SHOW } else { SW_HIDE });
}

fn production() -> sink::ScrollSink { sink::production(send_message) }

fn send_message(hwnd: u64, message: u32, wparam: u64, lparam: u64) -> Option<u64> {
    Some(send::send_for_current(hwnd, message, wparam, lparam))
}

fn styled(hwnd: u64, bar: i32) -> Option<bool> {
    let window = u32::try_from(hwnd).ok().and_then(ipc::win32_window::WindowId::from_raw)?;
    let cur = sched::live::current().filter(|cur| cur.is_nt_personality())?;
    let entries = GUI.lock();
    let entry = entries.iter().find(|entry| entry.group.ptr_eq(&Arc::downgrade(&cur.thread_group)))?;
    let value = entry.windows.lock().owned_scroll_state(window, bar).ok().map(|state| state.visible);
    value
}

/// Move the named standard bars into or out of the window frame; a scrollbar
/// control instead shows or hides its own window. # C: O(N_windows); # Sleeps: yes
fn show(hwnd: u64, bar: i32, visible: bool) -> u64 {
    if hwnd == 0 { return 0; }
    if bar == SB_CTL { show_window(hwnd, visible); return 1; }
    let Some((horizontal, vertical)) = show_targets(bar, visible) else { return 0; };
    let (touch_horizontal, touch_vertical) = show_touches(bar);
    let mut sink = production();
    let mut changed = false;
    for (target, wanted, touched) in [(SB_HORZ, horizontal, touch_horizontal), (SB_VERT, vertical, touch_vertical)] {
        if !touched { continue; }
        if styled(hwnd, target) == Some(wanted) { continue; }
        let moved = if wanted { sink.show_scrollbar(hwnd, target) } else { sink.hide_scrollbar(hwnd, target) };
        changed |= moved;
    }
    if changed { let _ = sink.frame_changed(hwnd, bar); }
    1
}

fn stored_flags(hwnd: u64, bar: i32) -> Option<u32> {
    let window = u32::try_from(hwnd).ok().and_then(ipc::win32_window::WindowId::from_raw)?;
    let cur = sched::live::current().filter(|cur| cur.is_nt_personality())?;
    let entries = GUI.lock();
    let entry = entries.iter().find(|entry| entry.group.ptr_eq(&Arc::downgrade(&cur.thread_group)))?;
    let value = entry.windows.lock().owned_scroll_state(window, bar).ok().map(|state| state.flags);
    value
}

/// # C: O(processes + windows)
pub(super) fn store_flags(hwnd: u64, bar: i32, flags: u32) -> bool {
    let Some(window) = u32::try_from(hwnd).ok().and_then(ipc::win32_window::WindowId::from_raw) else { return false; };
    let Some(cur) = sched::live::current().filter(|cur| cur.is_nt_personality()) else { return false; };
    let mut entries = GUI.lock();
    let Some(entry) = entries.iter_mut().find(|entry| entry.group.ptr_eq(&Arc::downgrade(&cur.thread_group))) else { return false; };
    let value = entry.windows.lock().set_scroll_flags(window, bar, flags).is_ok();
    value
}

/// The nonclient raster drew this standard bar inside the clip.
/// # C: O(processes + windows)
pub(crate) fn note_painted(hwnd: u64, bar: i32) {
    let Some(window) = u32::try_from(hwnd).ok().and_then(ipc::win32_window::WindowId::from_raw) else { return; };
    let Some(cur) = sched::live::current().filter(|cur| cur.is_nt_personality()) else { return; };
    let mut entries = GUI.lock();
    let Some(entry) = entries.iter_mut().find(|entry| entry.group.ptr_eq(&Arc::downgrade(&cur.thread_group))) else { return; };
    entry.windows.lock().set_standard_scroll_painted(window, bar, true);
}

/// Store the arrow-disable flags; a request that changes nothing reports so.
/// # C: O(N_windows); # Sleeps: yes
pub(crate) fn enable(hwnd: u64, bar: i32, flags: u32) -> u64 {
    let other_matched = if bar == ipc::win32_window::SB_BOTH {
        let matched = stored_flags(hwnd, SB_VERT) == Some(flags);
        if !store_flags(hwnd, SB_VERT, flags) { return 0; }
        if !matched { let mut sink = production(); sink.repaint_scrollbar(hwnd, SB_VERT, true); }
        matched
    } else { false };
    let target = enable_target(bar);
    let Some(previous) = stored_flags(hwnd, target) else { return 0; };
    if !store_flags(hwnd, target, flags) { return 0; }
    if enable_unchanged(bar, other_matched, previous == flags) { return 0; }
    if let Some(enabled) = control_window_enabled(target, flags) { let _ = crate::nt_window::enable_window_for_current(hwnd, enabled); }
    if target == SB_CTL { return super::control_refresh::for_current(hwnd, true, true, 1); }
    let mut sink = production();
    sink.repaint_scrollbar(hwnd, target, true);
    1
}

/// Fill one `SCROLLBARINFO` from the canonical bar owner; a client object
/// id is answered by the scrollbar window itself.
/// # C: O(N_windows); # Sleeps: yes
fn info(hwnd: u64, id: i32, output: u64) -> u64 {
    if defers_to_control(id) {
        return send::send_for_current(hwnd, SBM_GETSCROLLBARINFO, 0, output);
    }
    let Some(bar) = info_bar(id) else { return 0; };
    fill_info(hwnd, bar, output)
}

/// `SBM_GETSCROLLBARINFO`, and the standard bars of `NtUserGetScrollBarInfo`.
/// The record is checked for size before anything is computed.
/// # C: O(N_windows); # Sleeps: usercopy
// Accessibility snapshots and copyout buffers must not enlarge the ShowWindow dispatch frame.
#[inline(never)]
pub(crate) fn fill_info(hwnd: u64, bar: i32, output: u64) -> u64 {
    if output == 0 || !uaccess::get_user_u32(output).is_ok_and(info_size_valid) { return 0; }
    let Some(window) = u32::try_from(hwnd).ok().and_then(ipc::win32_window::WindowId::from_raw) else { return 0; };
    let metric = |index| ipc::win32_gdi::system_metric_default(index).unwrap_or(0);
    let (cx, cy) = (metric(super::proc_abi::SM_CXVSCROLL), metric(super::proc_abi::SM_CYHSCROLL));
    let filled = {
        let Some(cur) = sched::live::current().filter(|cur| cur.is_nt_personality()) else { return 0; };
        let entries = GUI.lock();
        let Some(entry) = entries.iter().find(|entry| entry.group.ptr_eq(&Arc::downgrade(&cur.thread_group))) else { return 0; };
        let mut windows = entry.windows.lock();
        // A standard bar's query allocates its state, as drawing it does.
        if bar != SB_CTL && windows.allocate_standard_scroll(window).is_err() { return 0; }
        let value = windows.scroll_bar_info(window, bar, cx, cy, super::proc_abi::DPI);
        drop(windows);
        value
    };
    let Ok(filled) = filled else { return 0; };
    if uaccess::copy_to_user(output, &encode_info(filled)).is_err() { return 0; }
    1
}
