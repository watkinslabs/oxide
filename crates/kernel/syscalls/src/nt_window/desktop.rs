//! The desktop window: one per desktop, shared by every process attached to it.
//!
//! The desktop window belongs to the desktop object, not to an application.
//! It is created thread-less with the desktop's window state, a real window
//! record of class `#32769` covering the display (`31fl§6`); every process on
//! the desktop resolves the same handle for it, including a process that has
//! created no window of its own. A parentless desktop-class window created
//! while it is thread-less is that same record, adopted by the creating
//! thread.
use core::sync::atomic::{AtomicU32, Ordering};
use ipc::win32_window::handle_space;
#[path = "desktop/close.rs"]
pub(crate) mod close;
#[path = "desktop/procedure.rs"]
pub(crate) mod procedure;

#[path = "desktop/bootstrap.rs"]
mod bootstrap;
#[allow(unused_imports)] // KI-0705: orphaned virtual-desktop bootstrap surface
pub(crate) use bootstrap::{prepare_bound_for_current, BoundDesktop, BootstrapError};
#[path = "desktop/bind.rs"]
mod bind;
#[allow(unused_imports)] // KI-0705: orphaned desktop-bind surface
pub(crate) use bind::bind_for_current;

/// Server handles already named: the message-only top windows.
static SERVER_HANDLES: AtomicU32 = AtomicU32::new(0);

/// The desktop window of the calling thread's desktop, built with the
/// desktop's window state when this is the desktop's first use. Every
/// request — in this process or another — is answered with the same handle.
/// # C: O(monitors) on first use, O(1) after
pub(crate) fn resolve_for_current() -> Option<u32> {
    let current = sched::live::current().filter(|task| task.is_nt_personality())?;
    let station = { let station = current.thread_group.nt_window_station.lock().clone(); station? };
    let membership = { let membership = current.nt_desktop.lock().clone(); membership };
    if let Ok(hwnd) = membership.resolve_root(&station) { return Some(hwnd); }
    let payload = membership.identity(&station).ok()?.desktop()?;
    super::owner::ensure_desktop_windows(&payload);
    payload.root().ok().map(|root| root.hwnd())
}

/// The window `task`'s desktop already has; never builds the desktop's
/// window state. # C: O(1)
pub(crate) fn existing_root_of(task: &sched::Task) -> Option<ipc::win32_window::WindowId> {
    let station = { let station = task.thread_group.nt_window_station.lock().clone(); station? };
    let membership = { let membership = task.nt_desktop.lock().clone(); membership };
    membership.resolve_root(&station).ok().and_then(ipc::win32_window::WindowId::from_raw)
}

/// The calling thread's desktop window as its desktop has it now, zero for
/// none; never builds the desktop's window state. # C: O(1)
pub(crate) fn existing_root_for_current() -> u64 {
    sched::live::current().and_then(|task| existing_root_of(&task)).map_or(0, |root| u64::from(root.raw()))
}

/// Whether `hwnd` is the calling thread's desktop window as its desktop has
/// it now; never builds the desktop's window state. # C: O(1)
pub(crate) fn is_desktop_window_for_current(hwnd: u32) -> bool {
    hwnd != 0 && sched::live::current().and_then(|task| existing_root_of(&task)).is_some_and(|root| root.raw() == hwnd)
}

/// Record the calling process as its desktop's process when `hwnd`, just
/// created, is the desktop window its thread adopted; the host display then
/// never shows it. # C: O(1)
/// # Ctx: NT syscall work fn, before the window is published, no GUI lock held
pub(crate) fn adopt_for_current(hwnd: u64) -> bool {
    let Some(current) = sched::live::current().filter(|task| task.is_nt_personality()) else { return false; };
    let Ok(hwnd) = u32::try_from(hwnd) else { return false; };
    let Some(station) = current.thread_group.nt_window_station.lock().clone() else { return false; };
    let membership = { let membership = current.nt_desktop.lock().clone(); membership };
    let Some(payload) = membership.identity(&station).ok().and_then(|desktop| desktop.desktop()) else { return false; };
    payload.adopt_root(hwnd, &current.thread_group)
}

/// The message-only top window of the calling thread's desktop, established
/// on first use from the window server's own handle block.
/// # C: O(1); # Sleeps: no
pub(crate) fn resolve_message_for_current() -> Option<u32> {
    let current = sched::live::current().filter(|task| task.is_nt_personality())?;
    let station = { let station = current.thread_group.nt_window_station.lock().clone(); station? };
    let membership = { let membership = current.nt_desktop.lock().clone(); membership };
    if let Ok(hwnd) = membership.resolve_message_root(&station) { return Some(hwnd); }
    let desktop = membership.identity(&station).ok()?;
    let payload = desktop.desktop()?;
    let hwnd = handle_space::server_window_handle(SERVER_HANDLES.fetch_add(1, Ordering::Relaxed));
    if hwnd == 0 { return None; }
    payload.publish_message_root(hwnd).ok()
}

/// Desktop HWND for NtUserGetDesktopWindow; zero only when the calling thread
/// is attached to no desktop at all. # C: O(1); # Sleeps: no
pub(crate) fn window_for_current() -> u64 {
    resolve_for_current().map(u64::from).unwrap_or(0)
}


