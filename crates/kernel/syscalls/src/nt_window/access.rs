//! Resolve the calling process's canonical window state. Every decision lives
//! in the window owner; this module only finds it.
use super::*;

/// Locate or create the calling process's window state for a mutation.
/// # C: O(N_processes)
pub(crate) fn with_state_mut<T>(f: impl FnOnce(&mut ipc::win32_window::WindowManager) -> T) -> Option<T> {
    crate::nt_window::owner::with_state_mut(f)
}

/// Read the calling process's window state; a process with none answers none.
/// # C: O(N_processes)
pub(crate) fn with_state<T>(f: impl FnOnce(&ipc::win32_window::WindowManager) -> T) -> Option<T> {
    crate::nt_window::owner::with_state(f)
}

/// Locate the calling process's deferred-position batches. # C: O(N_processes)
pub(crate) fn with_defer_mut<T>(f: impl FnOnce(&mut ipc::win32_window::DeferBatches) -> T) -> Option<T> {
    let cur = sched::live::current().filter(|task| task.is_nt_personality())?;
    let group = Arc::clone(&cur.thread_group);
    let mut entries = GUI.lock();
    let index = crate::nt_window::owner::entry_index(&mut entries, &group);
    Some(f(&mut entries[index].defer))
}

/// Mutate the desktop window state that holds one window, as the calling
/// process when it is attached to that desktop, else as the window's
/// creator. # C: O(N_processes + N_windows)
pub(crate) fn with_window_mut<T>(id: ipc::win32_window::WindowId,
    f: impl FnOnce(&mut ipc::win32_window::WindowManager) -> T) -> Option<T> {
    let caller = sched::live::current().filter(|task| task.is_nt_personality()).map(|task| Arc::downgrade(&task.thread_group));
    let mut entries = GUI.lock();
    entries.retain(|entry| entry.group.upgrade().is_some());
    let own = caller.and_then(|group| entries.iter().position(|entry| entry.group.ptr_eq(&group)))
        .filter(|index| entries[*index].windows.desktop().lock().get(id).is_some());
    let index = own.or_else(|| crate::nt_window::owner::window_owner_index(&entries, id))?;
    let value = f(&mut entries[index].windows.lock());
    Some(value)
}

/// Whether any desktop holds one window. # C: O(N_processes + N_windows)
pub(crate) fn window_exists(id: ipc::win32_window::WindowId) -> bool {
    GUI.lock().iter().any(|entry| entry.windows.desktop().lock().get(id).is_some())
}
