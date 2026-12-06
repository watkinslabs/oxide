//! Rectangle and placement reads of one window on the caller's desktop.
use super::*;

/// Resolve a visible window rectangle from the current NT process's canonical HWND state. # C: O(N_process_gui_states + N_windows)
pub fn window_rect_for_current(hwnd: u32) -> Option<(ipc::win32_window::WindowRect, bool)> {
    let cur = sched::live::current()?;
    if !cur.is_nt_personality() { return None; }
    let group = Arc::clone(&cur.thread_group);
    let window = ipc::win32_window::WindowId::from_raw(hwnd)?;
    let mut entries = GUI.lock();
    entries.retain(|entry| entry.group.upgrade().is_some());
    let index = entries.iter().position(|entry| entry.group.upgrade().is_some_and(|candidate| Arc::ptr_eq(&candidate, &group)))?;
    let state = &entries[index].windows.lock();
    let record = state.get(window)?;
    Some((state.rect(window)?, record.is_visible()))
}

/// Placement reads only the canonical record and rectangle. # C: O(processes + windows)
pub(crate) fn placement_context_for_current(hwnd: u64) -> Option<crate::nt_wine_window::placement::Context> {
    let cur = sched::live::current()?;
    if !cur.is_nt_personality() { return None; }
    let id = ipc::win32_window::WindowId::from_raw(u32::try_from(hwnd).ok()?)?;
    let entries = GUI.lock();
    let entry = entries.iter().find(|entry| entry.group.ptr_eq(&Arc::downgrade(&cur.thread_group)))?;
    let state = entry.windows.lock();
    let record = state.get(id)?;
    let context = crate::nt_wine_window::placement::Context {
        rect: state.rect(id)?, style: record.style, ex_style: record.ex_style,
    };
    Some(context)
}
