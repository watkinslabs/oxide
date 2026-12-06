// Canonical window release: the one cleanup every destroyed window takes,
// whether destroyed by `DestroyWindow`, by a rejected creation (`destroy.rs`)
// or by its thread's exit (`teardown.rs`).
use super::*;
use ipc::win32_window::WindowId;

/// Queued work naming the removed windows, cancelled under the GUI lock; a
/// paint DC a preparation still holds stays with it. # C: O(windows + queued work)
pub(super) fn cancel_queued(entry: &mut GuiEntry, removed: &[WindowId], paint_dcs: &mut Vec<u32>) {
    for window in removed { entry.paint_callbacks.cancel_window(window.raw() as u64); }
    for window in removed { entry.redraw.cancel_window(*window); }
    paint_dcs.retain(|dc| !entry.paint_callbacks.holds_dc(*dc));
}

/// Release what the removed windows held, outside the GUI lock, children
/// before their parents. `presented` is the manager's presented set read
/// before the removal: only those windows have a display counterpart to
/// destroy (`ipc::win32_window::display_retirements`).
/// # C: O(windows * presented + pending requests); # Sleeps: yes
pub(super) fn release_windows(group: &Arc<sched::thread_group::ThreadGroup>, removed: &[WindowId], presented: &[WindowId], atoms: Vec<u16>, paint_dcs: Vec<u32>) {
    let retired = ipc::win32_window::display_retirements(removed, presented);
    { let mut owner = USER_ATOMS.lock(); for atom in atoms { owner.release_property_atom(atom); } }
    for dc in paint_dcs { let _ = crate::nt_gdi::delete_paint_dc_current(dc); }
    for window in removed {
        let hwnd = window.raw() as u64;
        paint_cleanup::window_for_current(hwnd);
        // Drain any preparation still retained for this window; the queue
        // cancellation only marks it, it does not free what a procedure holds.
        paint_callbacks::cancel_window_current(hwnd);
        send::cancel_window(group, hwnd);
        clipboard_forget_window(*window);
        if retired.contains(window) { let _ = bridge::publish_destroy_current(hwnd); }
        crate::nt_gdi::destroy_window_dc_for_current(window.raw());
    }
}

/// Remove `window`'s subtree from the canonical owner and release it.
/// # C: O(windows² + pending requests); # Sleeps: yes
pub(super) fn destroy_subtree_for_current(window: WindowId) {
    let Some(cur) = sched::live::current() else { return; };
    let group = Arc::clone(&cur.thread_group);
    let (removed, presented, atoms, paint_dcs, tops) = {
        let mut entries = GUI.lock();
        let Some(entry) = entries.iter_mut().find(|entry| entry.group.ptr_eq(&Arc::downgrade(&group))) else { return; };
        // Windows whose parent is the desktop post it their release (`31fl§6`).
        let tops = entry.windows.lock().position_siblings(None);
        let windows = entry.windows.lock().destruction_order(window).unwrap_or_default();
        let presented = entry.windows.lock().presented();
        let mut paint_dcs = windows.iter().filter_map(|id| entry.windows.lock().paint_session(*id).ok().map(|session| session.dc).filter(|dc| *dc != 0)).collect::<Vec<_>>();
        let Ok((_, atoms)) = entry.windows.lock().destroy_with_property_atoms(window) else { return; };
        cancel_queued(entry, &windows, &mut paint_dcs);
        (windows.into_iter().rev().collect::<Vec<_>>(), presented, atoms, paint_dcs, tops)
    };
    release_windows(&group, &removed, &presented, atoms, paint_dcs);
    parent_notify::post_desktop(&cur, &parent_notify::desktop_destroy_notices(&tops, &removed));
}
