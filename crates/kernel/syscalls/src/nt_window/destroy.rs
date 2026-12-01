// Window destruction (`31fd`): the one owner of `DestroyWindow` and of a
// rejected creation's destruction. `WM_DESTROY` goes to the window first and
// then to its children; `WM_NCDESTROY` to every window after its own
// children; the canonical release (`release.rs`) follows.
use super::*;
use super::winproc::{call_window_proc, CallKind, LParam};
use ipc::win32_window::{WindowError, WindowId};

const WM_DESTROY: u32 = 0x0002;
const WM_NCDESTROY: u32 = 0x0082;

/// Reserve `window`'s subtree for destruction on the calling thread.
/// `Ok(false)`: a destruction of it is already running.
/// # C: O(processes + windows)
fn reserve(window: WindowId) -> Result<bool, WindowError> {
    let cur = sched::live::current().ok_or(WindowError::NoSuchWindow)?;
    let mut entries = GUI.lock();
    let entry = entries.iter_mut().find(|entry| entry.group.ptr_eq(&Arc::downgrade(&cur.thread_group))).ok_or(WindowError::NoSuchWindow)?;
    entry.state.begin_destroy(cur.tid as u64, window)
}

/// One subtree order, taken from the canonical owner. # C: O(processes + windows²)
fn order(window: WindowId, post: bool) -> Vec<WindowId> {
    let Some(cur) = sched::live::current() else { return Vec::new(); };
    let entries = GUI.lock();
    let Some(entry) = entries.iter().find(|entry| entry.group.ptr_eq(&Arc::downgrade(&cur.thread_group))) else { return Vec::new(); };
    if post { entry.state.destruction_post_order(window) } else { entry.state.destruction_order(window) }.unwrap_or_default()
}

/// Send one destruction message to a window still alive. A window with no
/// procedure takes the default procedure's answer, which does nothing here.
/// # C: O(processes + windows) plus the procedure; # Sleeps: yes
fn send_destroy_message(window: WindowId, message: u32) {
    let Some(cur) = sched::live::current() else { return; };
    let wndproc = {
        let entries = GUI.lock();
        entries.iter().find(|entry| entry.group.ptr_eq(&Arc::downgrade(&cur.thread_group)))
            .and_then(|entry| entry.state.get(window)).map(|record| record.wndproc)
    };
    if wndproc.is_some_and(|wndproc| wndproc != 0) {
        let _ = call_window_proc(window.raw() as u64, message, 0, LParam::Value(0), CallKind::SENT);
    }
}

/// `WM_NCDESTROY` children first, then the canonical release of the subtree.
/// # C: O(windows²) plus the procedures; # Sleeps: yes
fn finish(window: WindowId) {
    for id in order(window, true) { send_destroy_message(id, WM_NCDESTROY); }
    release::destroy_subtree_for_current(window);
}

/// DestroyWindow: answers the NTSTATUS of the native service.
/// # C: O(windows²) plus the procedures; # Sleeps: yes
/// # Ctx: NT syscall work fn, no GUI lock held
pub(crate) fn destroy_for_current(hwnd: u64) -> u64 {
    let Some(window) = valid_window(hwnd) else { return STATUS_INVALID_HANDLE; };
    match reserve(window) {
        Ok(true) => {}
        Ok(false) => return STATUS_SUCCESS,
        Err(WindowError::WrongThread) => return STATUS_ACCESS_DENIED,
        Err(_) => return STATUS_INVALID_HANDLE,
    }
    // The window first, then each child; a procedure can create or destroy
    // windows, so each is checked when its turn comes.
    for id in order(window, false) { send_destroy_message(id, WM_DESTROY); }
    finish(window);
    STATUS_SUCCESS
}

/// Destroy a window whose creation failed: no `WM_DESTROY`, only
/// `WM_NCDESTROY` and the release. # C: O(windows²) plus the procedures; # Sleeps: yes
pub(super) fn abandon_for_current(hwnd: u64) {
    let Some(window) = valid_window(hwnd) else { return; };
    if reserve(window) == Ok(true) { finish(window); }
}
