//! Thread-exit window teardown: revoke canonical HWNDs before cancelling
//! sends, while the exiting Task still owns its mm; the windows then take the
//! canonical release (`release.rs`).
use super::*;
use super::release::{cancel_queued, release_windows};

/// # C: O(windows³ + pending requests); # Sleeps: yes; no GUI lock across usercopy/transport.
pub(crate) fn cleanup_thread_at_exit(task: &sched::Task) {
    paint_callbacks::cancel_current_thread();
    let group = &task.thread_group;
    let (removed, atoms, paint_dcs) = {
        let mut entries = GUI.lock();
        let Some(entry) = entries.iter_mut().find(|e| e.group.ptr_eq(&Arc::downgrade(group))) else { return; };
        let (removed, atoms, mut paint_dcs) = entry.state.exit_thread_with_resources(task.tid as u64);
        entry.redraw.cancel_thread(task.tid as u64);
        entry.scroll_pending.cancel_tid(task.tid as u64);
        cancel_queued(entry, &removed, &mut paint_dcs);
        crate::nt_retrieval_policy::cancel_thread(&mut entry.retrievals, task.tid as u64);
        hardware::cancel_thread(entry, task.tid as u64);
        entry.contexts.cleanup_thread(task.tid as u64);
        (removed, atoms, paint_dcs)
    };
    // Every hook reference the retiring thread holds goes with it, or a later
    // transaction names a dead thread.
    hook_forget_thread(task.tid as u64);
    // Revocation above prevents a concurrent sender from admitting new work for
    // the retiring owner between this cancellation and scheduler retirement.
    position::cancel_position_thread(group, task.tid as u64);
    send::cancel_thread(group, task.tid as u64);
    release_windows(group, &removed, atoms, paint_dcs);
}
