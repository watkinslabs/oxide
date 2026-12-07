//! Live activation host and entry points. Every record call takes the GUI
//! lock itself and releases it; no lock is held across a send, a CBT hook or
//! a WinEvent.
use super::flow::{self, ActivationHost, Foreground};
use super::rules::set_foreground;
use alloc::sync::Arc;
use alloc::vec::Vec;
use ipc::win32_window::{WindowId, WindowManager, WindowRecord, GA_ROOT};
use crate::nt_window::{bridge, send, valid_window, winproc, GuiEntry, GUI};
use crate::nt_window::winproc::cbt::CbtParam;

fn current_index(entries: &mut Vec<GuiEntry>) -> Option<usize> {
    let cur = sched::live::current().filter(|task| task.is_nt_personality())?;
    entries.retain(|entry| entry.group.upgrade().is_some());
    entries.iter().position(|entry| entry.group.ptr_eq(&Arc::downgrade(&cur.thread_group)))
}

fn with_current<T>(f: impl FnOnce(&mut WindowManager) -> T) -> Option<T> {
    let mut entries = GUI.lock();
    let index = current_index(&mut entries)?;
    let value = Some(f(&mut entries[index].windows.lock()));
    value
}

/// One window's record, from whichever process holds it. # C: O(processes + windows)
fn record(hwnd: u64) -> Option<WindowRecord> {
    let window = valid_window(hwnd)?;
    GUI.lock().iter().find_map(|entry| entry.windows.desktop().lock().get(window))
}

fn raw(window: Option<WindowId>) -> u64 { window.map_or(0, |window| u64::from(window.raw())) }

struct Live;

impl ActivationHost for Live {
    fn active(&mut self) -> u64 { raw(with_current(|state| state.active_window()).flatten()) }
    fn focus(&mut self) -> u64 { raw(with_current(|state| state.focused()).flatten()) }
    fn foreground(&mut self) -> u64 { crate::nt_window::foreground_window() }
    fn set_active_record(&mut self, hwnd: u64) -> Option<u64> {
        let window = if hwnd == 0 { None } else { Some(valid_window(hwnd)?) };
        with_current(|state| state.set_active(window).ok().map(raw)).flatten()
    }
    fn set_focus_record(&mut self, hwnd: u64) -> Option<u64> {
        let window = if hwnd == 0 { None } else { Some(valid_window(hwnd)?) };
        let tid = sched::live::current()?.tid as u64;
        with_current(|state| state.set_focus(tid, window).ok().map(raw)).flatten()
    }
    fn set_foreground_record(&mut self, hwnd: u64, _internal: bool) -> Option<Foreground> {
        let desktop = hwnd != 0 && hwnd == crate::nt_window::desktop::window_for_current();
        let window = if desktop { None } else { Some(valid_window(hwnd)?) };
        let mut entries = GUI.lock();
        let caller = current_index(&mut entries)?;
        let target = match window { Some(window) => Some(crate::nt_window::owner::window_owner_index(&entries, window)?), None => None };
        let old = entries.iter().position(|entry| entry.foreground);
        let previous = old.map_or(0, |index| raw(entries[index].windows.lock().active_window()));
        set_foreground(entries.iter_mut().map(|entry| &mut entry.foreground), target);
        Some(Foreground { previous, send_old: previous != 0 && old != Some(caller), send_new: target != Some(caller) })
    }
    fn is_window(&mut self, hwnd: u64) -> bool { record(hwnd).is_some() }
    fn style(&mut self, hwnd: u64) -> u32 { record(hwnd).map_or(0, |record| record.style) }
    fn parent(&mut self, hwnd: u64) -> u64 { raw(record(hwnd).and_then(|record| record.parent)) }
    fn message_only(&mut self, hwnd: u64) -> bool { record(hwnd).is_some_and(|record| record.parent.is_none() && (record.message_only || record.message_root)) }
    fn root(&mut self, hwnd: u64) -> u64 {
        let Some(window) = valid_window(hwnd) else { return 0; };
        raw(GUI.lock().iter().find_map(|entry| { let state = entry.windows.desktop().lock(); state.get(window).and_then(|_| state.ancestor(window, GA_ROOT)) }))
    }
    fn thread(&mut self, hwnd: u64) -> u64 { record(hwnd).map_or(0, |record| record.owner_tid) }
    fn client_thread(&mut self, thread: u64) -> u64 { crate::nt_window::client_ids::client_tid(thread) }
    fn top_levels(&mut self) -> Vec<u64> {
        with_current(|state| state.siblings_top_first(None).into_iter()
            .filter(|window| state.get(*window).is_some_and(|record| !record.message_only))
            .map(|window| u64::from(window.raw())).collect()).unwrap_or_default()
    }
    fn default_ime(&mut self, hwnd: u64) -> u64 {
        use crate::nt_wine_window::query_window::WINDOW_DEFAULT_IME_WINDOW;
        crate::nt_window::imc::query_window_facts(hwnd, WINDOW_DEFAULT_IME_WINDOW, timekeeper::monotonic_ns())
            .map_or(0, |facts| facts.default_ime_window)
    }
    fn send(&mut self, hwnd: u64, message: u32, wparam: u64, lparam: u64) -> u64 { send::send_for_current(hwnd, message, wparam, lparam) }
    fn notify(&mut self, hwnd: u64, message: u32, wparam: u64, lparam: u64) { let _ = send::notify_any(hwnd, message, wparam, lparam); }
    fn broadcast(&mut self, message: u32, wparam: u64) {
        for window in self.top_levels() { let _ = send::send_for_current(window, message, wparam, 0); }
    }
    fn post_desktop(&mut self, message: u32, wparam: u64, lparam: u64) {
        let desktop = crate::nt_window::desktop::window_for_current();
        let _ = crate::nt_window::user_input::post_message_for_current(desktop, message, wparam, lparam as i64);
    }
    fn win_event(&mut self, event: u32, hwnd: u64, object_id: i32) {
        crate::nt_wine_window::hook_raw::kernel::notify_object_event(event, hwnd, object_id);
    }
    fn cbt(&mut self, code: i32, wparam: u64, param: CbtParam<'_>) -> bool { winproc::call_cbt(code, wparam, param) }
    fn display_activate(&mut self, hwnd: u64, _previous: u64) { let _ = bridge::publish_position_current(hwnd, None, true); }
}

fn wake_current() {
    let wait = { let mut entries = GUI.lock(); current_index(&mut entries).map(|index| Arc::clone(&entries[index].wait)) };
    if let Some(wait) = wait { wait.wake_all(); }
}

/// NtUserSetActiveWindow: the previous active window, zero with the Win32
/// error set when refused. # C: as `flow::set_active_window`; # Sleeps: yes
pub(crate) fn set_active_window_for_current(hwnd: u64) -> u64 {
    let answer = flow::set_active_window_call(&mut Live, hwnd);
    wake_current();
    match answer { Ok(previous) => previous, Err(error) => { crate::nt_rtl::set_last_win32_error(u64::from(error)); 0 } }
}

/// WM_WINE_SETACTIVEWINDOW received by `hwnd`: `window` to activate (zero
/// deactivates), `new_active_thread` the thread taking activation.
/// # C: as `flow::set_active_window`; # Sleeps: yes
pub(crate) fn set_active_window_message_for_current(hwnd: u64, window: u64, new_active_thread: u64) -> u64 {
    let answer = flow::set_active_window_message(&mut Live, hwnd, window, new_active_thread);
    wake_current();
    answer
}

/// NtUserSetFocus: the previous focus window, zero with the Win32 error set
/// when refused. # C: as `flow::set_focus`; # Sleeps: yes
pub(crate) fn set_focus_for_current(hwnd: u64) -> u64 {
    let answer = flow::set_focus(&mut Live, hwnd);
    wake_current();
    super::super::position::dropdown_trace::focus(hwnd, *answer.as_ref().unwrap_or(&0));
    match answer { Ok(previous) => previous, Err(error) => { crate::nt_rtl::set_last_win32_error(u64::from(error)); 0 } }
}

/// An accepted WM_MOUSEACTIVATE: `root` becomes the foreground window by a
/// click. # C: as `flow::set_foreground_window`; # Sleeps: yes
pub(crate) fn activate_for_current(root: WindowId, mouse: bool) -> bool {
    let done = flow::set_foreground_window(&mut Live, u64::from(root.raw()), mouse, false);
    wake_current();
    done
}

/// NtUserSetForegroundWindow. # C: as `flow::set_foreground_window`; # Sleeps: yes
pub(crate) fn set_foreground_window(hwnd: u64) -> bool {
    let done = flow::set_foreground_window(&mut Live, hwnd, false, false);
    wake_current();
    done
}

/// The internal foreground change a display or the window manager itself
/// makes (`NtUserSetForegroundWindowInternal`). # C: as `flow::set_foreground_window`; # Sleeps: yes
pub(crate) fn set_foreground_internal(hwnd: u64) -> bool {
    let done = flow::set_foreground_window(&mut Live, hwnd, false, true);
    wake_current();
    done
}

/// The display's focus driver message, on `hwnd`'s own thread.
/// # C: as `flow::display_focus`; # Sleeps: yes
pub(crate) fn display_focus_for_current(hwnd: u64, focused: bool) {
    // Whether the display reported a gain or a loss, and what the foreground
    // was, is the first question when a click or a key goes elsewhere.
    klog::write_raw(b"[WINDOWS-DISPLAY-FOCUS] hwnd=");
    klog::write_hex_u64(hwnd);
    klog::write_raw(b" focused=");
    klog::write_hex_u64(u64::from(focused));
    klog::write_raw(b" foreground=");
    klog::write_hex_u64(Live.foreground());
    klog::write_raw(b" active=");
    klog::write_hex_u64(Live.active());
    klog::write_raw(b"\n");
    flow::display_focus(&mut Live, hwnd, focused);
    // Losing the foreground releases the cursor clip, and the display lets
    // the pointer go with it.
    if !focused && crate::nt_window::user_input::release_clip_for_current() {
        let _ = crate::nt_window::bridge::publish_clip_cursor_current(hwnd, None);
    }
    wake_current();
}

/// activate_other_window: hand activation from `hwnd` (hidden, destroyed,
/// or asked through NtUserCallHwnd) to the window that follows it.
/// # C: O(windows) plus `flow::activate_other_window`; # Sleeps: yes
pub(crate) fn activate_other_window_for_current(hwnd: u64) {
    let next = valid_window(hwnd).and_then(|window| with_current(|state| state.activation_successor(window)).flatten());
    flow::activate_other_window(&mut Live, hwnd, raw(next));
    wake_current();
}
