//! Lifetime `WM_PARENTNOTIFY` delivery: the parent the canonical window state
//! names (`WindowManager::parent_notify`) hears the event through the
//! synchronous send owner.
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
            .and_then(|entry| entry.state.parent_notify(window, event))
    };
    if let Some(notify) = notify {
        let _ = send::send_for_current(u64::from(notify.parent.raw()), WM_PARENTNOTIFY, notify.wparam, notify.lparam);
    }
}
