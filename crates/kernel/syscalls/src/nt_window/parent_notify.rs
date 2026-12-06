//! Lifetime `WM_PARENTNOTIFY` delivery: the parent the canonical window state
//! names (`WindowManager::parent_notify`) hears the event through the
//! synchronous send owner; a window whose parent is the desktop window posts
//! that window instead (`WindowManager::desktop_notify`, `31fl§6`), reaching
//! the desktop process's thread wherever it runs.
use super::*;
use ipc::win32_window::{hardware::WM_PARENTNOTIFY, Lifetime, WindowId};

/// Tell `window`'s parent of its creation or destruction, if it owes that.
/// # C: O(processes + windows) plus the parent's procedure; # Sleeps: yes
/// # Ctx: NT syscall work fn, no GUI lock held
pub(super) fn notify_for_current(window: WindowId, event: Lifetime) {
    let Some(cur) = sched::live::current() else { return; };
    let notify = {
        let entries = GUI.lock();
        entries.iter().find(|entry| entry.group.ptr_eq(&Arc::downgrade(&cur.thread_group)))
            .and_then(|entry| entry.windows.lock().parent_notify(window, event))
    };
    if let Some(notify) = notify {
        let _ = send::send_for_current(u64::from(notify.parent.raw()), WM_PARENTNOTIFY, notify.wparam, notify.lparam);
    }
}

/// Post the desktop window of `task`'s desktop one `WM_PARENTNOTIFY` per
/// notice. A desktop with no window yet hears nothing and is never started
/// for this; the thread-less desktop window refuses the post, as the
/// reference does, and the answer is ignored there too.
/// # C: O(notices × (N_nt_processes + N_windows)); # Ctx: no GUI lock held
pub(super) fn post_desktop(task: &sched::Task, notices: &[(u64, i64)]) {
    if notices.is_empty() { return; }
    let Some(root) = super::desktop::existing_root_of(task) else { return; };
    for &(wparam, lparam) in notices {
        let _ = super::owner::post_to_owner(root, ipc::win32_window::WinMessage { hwnd: Some(root), message: WM_PARENTNOTIFY, wparam, lparam });
    }
}

/// The creation notice `window` posts its desktop, if its parent is the
/// desktop window. # C: O(processes + windows); # Ctx: no GUI lock held
pub(super) fn notify_desktop_for_current(window: WindowId) {
    let Some(cur) = sched::live::current() else { return; };
    let notice = super::access::with_state(|state| state.desktop_notify(window, Lifetime::Create)).flatten();
    if let Some(notice) = notice { post_desktop(&cur, &[notice]); }
}

/// The destruction notices of the windows in `removed` whose parent was the
/// desktop window when `tops` was taken, before their release. # C: O(removed × tops)
pub(super) fn desktop_destroy_notices(tops: &[WindowId], removed: &[WindowId]) -> Vec<(u64, i64)> {
    removed.iter().filter(|window| tops.contains(window))
        .map(|window| (u64::from(Lifetime::Destroy.message()), i64::from(window.raw()))).collect()
}
