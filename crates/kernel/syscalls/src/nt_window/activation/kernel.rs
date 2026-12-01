//! Live activation entry points: every one changes the active window and
//! the foreground flags under one GUI lock, then wakes the process's waiters.
use super::*;
use alloc::sync::Arc;
use crate::nt_window::{valid_window, GuiEntry, GUI};

/// Change process `index`'s active window (`None` deactivates the current
/// one), answering the previous one, and settle the foreground flags.
/// # C: O(windows² + notifications + processes); # Lk: GUI held by caller
pub(in crate::nt_window) fn commit_locked(entries: &mut [GuiEntry], index: usize, window: Option<WindowId>, mouse: bool) -> Result<Option<WindowId>, WindowError> {
    let state = &mut entries[index].state;
    let previous = state.active_window();
    match window {
        Some(window) => state.activate(window, true, mouse)?,
        None => if let Some(previous) = previous { state.activate(previous, false, false)?; },
    }
    sync_locked(entries, index);
    Ok(previous)
}

/// Settle the foreground flags after process `index`'s activation changed
/// inside another owner's transaction under the same lock (a SetWindowPos,
/// the display's focus). # C: O(processes); # Lk: GUI held by caller
pub(in crate::nt_window) fn sync_locked(entries: &mut [GuiEntry], index: usize) {
    let holds = entries[index].state.active_window().is_some();
    foreground(entries.iter_mut().map(|entry| &mut entry.foreground), index, holds);
}

fn current_index(entries: &mut alloc::vec::Vec<GuiEntry>) -> Option<usize> {
    let cur = sched::live::current().filter(|task| task.is_nt_personality())?;
    entries.retain(|entry| entry.group.upgrade().is_some());
    entries.iter().position(|entry| entry.group.ptr_eq(&Arc::downgrade(&cur.thread_group)))
}

/// `sync_locked` for the calling process, taking the lock. # C: O(processes)
pub(crate) fn sync_current() {
    let mut entries = GUI.lock();
    if let Some(index) = current_index(&mut entries) { sync_locked(&mut entries, index); }
}

/// NtUserSetActiveWindow and WM_WINE_SETACTIVEWINDOW: the previous active
/// window, zero with ERROR_INVALID_WINDOW_HANDLE for no window.
/// # C: O(processes + windows² + notifications); # Sleeps: no
pub(crate) fn set_active_window_for_current(hwnd: u64) -> u64 {
    let outcome = {
        let mut entries = GUI.lock();
        let Some(index) = current_index(&mut entries) else { return 0; };
        let state = &entries[index].state;
        let window = valid_window(hwnd);
        let style = window.and_then(|window| state.get(window)).map(|record| record.style);
        let active = state.active_window().map_or(0, |window| u64::from(window.raw()));
        match admit(hwnd, style, active) {
            Err(error) => Err(error),
            Ok(Admit::Answer(active)) => Ok((active, None)),
            Ok(Admit::Activate(target)) => {
                let target = target.and(window);
                let previous = commit_locked(&mut entries, index, target, false).ok().flatten();
                Ok((previous.map_or(0, |window| u64::from(window.raw())), Some(Arc::clone(&entries[index].wait))))
            }
        }
    };
    match outcome {
        Err(error) => { crate::nt_rtl::set_last_win32_error(u64::from(error)); 0 }
        Ok((previous, wait)) => { if let Some(wait) = wait { wait.wake_all(); } previous }
    }
}

/// Activate `root` for the calling process: an accepted WM_MOUSEACTIVATE
/// (`mouse`) or the window a hide hands activation to.
/// # C: O(processes + windows² + notifications); # Sleeps: no
pub(crate) fn activate_for_current(root: WindowId, mouse: bool) -> bool {
    let wait = {
        let mut entries = GUI.lock();
        let Some(index) = current_index(&mut entries) else { return false; };
        if commit_locked(&mut entries, index, Some(root), mouse).is_err() { return false; }
        Arc::clone(&entries[index].wait)
    };
    wait.wake_all();
    true
}

/// SetForegroundWindow: the window's process becomes the foreground one and
/// the window its active window. # C: O(processes + windows² + notifications)
pub(crate) fn set_foreground_window(hwnd: u64) -> bool {
    let Some(window) = valid_window(hwnd) else { return false; };
    let wait = {
        let mut entries = GUI.lock();
        entries.retain(|entry| entry.group.upgrade().is_some());
        let Some(index) = entries.iter().position(|entry| entry.state.get(window).is_some()) else { return false; };
        if commit_locked(&mut entries, index, Some(window), false).is_err() { return false; }
        Arc::clone(&entries[index].wait)
    };
    wait.wake_all();
    true
}
