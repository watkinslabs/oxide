// Window destruction (`31fd`): the one owner of `DestroyWindow` and of a
// rejected creation's destruction. A child's parent hears `WM_PARENTNOTIFY`
// first; `WM_DESTROY` goes to the window first and
// then to its children; `WM_NCDESTROY` to every window after its own
// children; the canonical release (`release.rs`) follows.
use super::*;
use super::winproc::{self, call_window_proc, CallKind, LParam};
use super::winproc::cbt::{CbtParam, HCBT_DESTROYWND};
use ipc::win32_window::{Lifetime, WindowError, WindowId};

const WM_DESTROY: u32 = 0x0002;
const WM_NCDESTROY: u32 = 0x0082;

/// Reserve `window`'s subtree for destruction on the calling thread.
/// `Ok(false)`: a destruction of it is already running.
/// # C: O(processes + windows)
fn reserve(window: WindowId) -> Result<bool, WindowError> {
    let cur = sched::live::current().ok_or(WindowError::NoSuchWindow)?;
    let mut entries = GUI.lock();
    let entry = entries.iter_mut().find(|entry| entry.group.ptr_eq(&Arc::downgrade(&cur.thread_group))).ok_or(WindowError::NoSuchWindow)?;
    let value = entry.windows.lock().begin_destroy(cur.tid as u64, window);
    value
}

/// Whether `window` belongs to the calling thread; `None` when it is no window.
/// # C: O(processes + windows)
fn owned_by_caller(window: WindowId) -> Option<bool> {
    let cur = sched::live::current()?;
    let entries = GUI.lock();
    let record = entries.iter().find(|entry| entry.group.ptr_eq(&Arc::downgrade(&cur.thread_group)))?.windows.lock().get(window)?;
    Some(record.owner_tid == cur.tid as u64)
}

/// Whether `window` is the calling process's active window. # C: O(processes)
fn is_active(window: WindowId) -> bool {
    let Some(cur) = sched::live::current() else { return false; };
    GUI.lock().iter().find(|entry| entry.group.ptr_eq(&Arc::downgrade(&cur.thread_group)))
        .is_some_and(|entry| entry.windows.lock().active_window() == Some(window))
}

/// Release a window whose creation the CBT hook refused: no message at all.
/// # C: O(windows²)
pub(super) fn discard_for_current(window: WindowId) {
    if reserve(window) == Ok(true) { release::destroy_subtree_for_current(window); }
}

/// One subtree order, taken from the canonical owner. # C: O(processes + windows²)
fn order(window: WindowId, post: bool) -> Vec<WindowId> {
    let Some(cur) = sched::live::current() else { return Vec::new(); };
    let entries = GUI.lock();
    let Some(entry) = entries.iter().find(|entry| entry.group.ptr_eq(&Arc::downgrade(&cur.thread_group))) else { return Vec::new(); };
    let state = entry.windows.lock();
    let order = if post { state.destruction_post_order(window) } else { state.destruction_order(window) }.unwrap_or_default();
    order
}

/// Send one destruction message to a window still alive. A window with no
/// procedure takes the default procedure's answer, which does nothing here.
/// # C: O(processes + windows) plus the procedure; # Sleeps: yes
fn send_destroy_message(window: WindowId, message: u32) {
    let Some(cur) = sched::live::current() else { return; };
    let wndproc = {
        let entries = GUI.lock();
        entries.iter().find(|entry| entry.group.ptr_eq(&Arc::downgrade(&cur.thread_group)))
            .and_then(|entry| entry.windows.lock().get(window)).map(|record| record.wndproc)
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
    match owned_by_caller(window) {
        Some(true) => {}
        Some(false) => return STATUS_ACCESS_DENIED,
        None => return STATUS_INVALID_HANDLE,
    }
    // Neither root is ever destroyed, not even by the desktop process whose
    // window the desktop window is (`31fl§6`); that thread's exit only
    // detaches it.
    if super::access::with_state(|state| state.get(window).is_some_and(|record| record.is_root())).unwrap_or(false) { return STATUS_ACCESS_DENIED; }
    // The CBT hook may veto the destruction before anything happens to it.
    if winproc::call_cbt(HCBT_DESTROYWND, window.raw() as u64, CbtParam::Value(0)) { return STATUS_ACCESS_DENIED; }
    // A menu drawn in the window ends before the window hears anything.
    let _ = menu_raw::end_for_destroy_for_current(u64::from(window.raw()));
    // A child's parent hears of the destruction before anything happens to
    // it; the parent's procedure may destroy it first.
    parent_notify::notify_for_current(window, Lifetime::Destroy);
    if owned_by_caller(window).is_none() { return STATUS_SUCCESS; }
    // A visible window is hidden before anything is destroyed: a child as
    // ShowWindow hides it, anything else by a hiding position change. Either
    // may run procedures that destroy it first.
    hide(window);
    if owned_by_caller(window).is_none() { return STATUS_SUCCESS; }
    destroy_owned(window);
    if owned_by_caller(window).is_none() { return STATUS_SUCCESS; }
    match reserve(window) {
        Ok(true) => {}
        Ok(false) => return STATUS_SUCCESS,
        Err(WindowError::WrongThread) => return STATUS_ACCESS_DENIED,
        Err(_) => return STATUS_INVALID_HANDLE,
    }
    // The window first, then each child; a procedure can create or destroy
    // windows, so each is checked when its turn comes.
    for id in order(window, false) {
        // An active window hands activation on before it hears WM_DESTROY.
        if is_active(id) { activation::activate_other_window_for_current(u64::from(id.raw())); }
        // The clipboard owner renders what it still owes before it goes.
        clipboard_release_owner(id);
        send_destroy_message(id, WM_DESTROY);
    }
    finish(window);
    STATUS_SUCCESS
}

/// A top-level window's owned windows go before it hears `WM_DESTROY`: the
/// calling thread's are destroyed, another thread's lose their owner. Each
/// destruction runs procedures that may own or destroy more, so the scan
/// repeats until it destroys nothing. # C: O(windows³) plus the procedures; # Sleeps: yes
fn destroy_owned(window: WindowId) {
    use ipc::win32_window::styles::WS_CHILD;
    let Some(cur) = sched::live::current() else { return; };
    let Some(style) = super::access::with_state(|state| state.get(window).map(|record| record.style)).flatten() else { return; };
    if style & WS_CHILD != 0 { return; }
    loop {
        let Some(mine) = super::access::with_state_mut(|state| {
            let (mine, other) = state.owned_for_destroy(window, cur.tid as u64);
            for id in other { let _ = state.set_window_owner(id, None); }
            mine
        }) else { return; };
        if mine.is_empty() { return; }
        for id in mine { let _ = destroy_for_current(u64::from(id.raw())); }
    }
}

/// Hide a visible window as its destruction begins. # Sleeps: yes
fn hide(window: WindowId) {
    use ipc::win32_window::destroy_hide::{destroy_hide, DestroyHide};
    let Some(style) = super::access::with_state(|state| state.get(window).map(|record| record.style)).flatten() else { return; };
    let hwnd = u64::from(window.raw());
    match destroy_hide(style) {
        DestroyHide::None => {}
        DestroyHide::Show(command) => { let _ = super::show_window::show_for_current(hwnd, command); }
        DestroyHide::Position(flags) => { let _ = crate::nt_wine_window::position::set(&[hwnd, 0, 0, 0, 0, 0, u64::from(flags)]); }
    }
}

/// Destroy a window whose creation failed: no `WM_DESTROY`, only
/// `WM_NCDESTROY` and the release. # C: O(windows²) plus the procedures; # Sleeps: yes
pub(super) fn abandon_for_current(hwnd: u64) {
    let Some(window) = valid_window(hwnd) else { return; };
    if reserve(window) == Ok(true) { finish(window); }
}
