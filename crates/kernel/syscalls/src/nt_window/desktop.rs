//! The desktop window: one per desktop, shared by every process attached to it.
//!
//! The desktop window belongs to the desktop object, not to an application.
//! Every process on a desktop resolves the same handle for it, including a
//! process that has created no window of its own, and a second instance of an
//! application resolves the same handle as the first. Its handle is drawn from
//! the window server's own block of the system-wide handle space, so no
//! application's window can ever carry that value. Once the desktop process
//! runs, the desktop window is that process's window instead (`31fl§6`).
use core::sync::atomic::{AtomicU32, Ordering};
use ipc::win32_window::handle_space;
use sched::nt_object::{NtObject, RootRequest};
use crate::nt_desktop_process as policy;
#[cfg(target_arch = "x86_64")]
use crate::nt_process_create::desktop_launch as launch;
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

/// Server handles already named. Desktop windows and message-only top windows
/// are the only windows drawn from the server's block, so one counter names
/// them all.
static SERVER_HANDLES: AtomicU32 = AtomicU32::new(0);
const NS_PER_MS: u64 = 1_000_000;

/// The desktop window of the calling thread's desktop. With none yet, the
/// first request starts the desktop process and waits for it to go input-idle
/// or end, whichever is first (`31fl§6`); whatever window the desktop then has is the answer, and a
/// desktop still without one gets the thread-less window. Every later
/// request — in this process or another — is answered with the same handle.
/// # C: O(1) once established; # Sleeps: yes, while the desktop process starts
pub(crate) fn resolve_for_current() -> Option<u32> {
    let current = sched::live::current().filter(|task| task.is_nt_personality())?;
    let station = { let station = current.thread_group.nt_window_station.lock().clone(); station? };
    let membership = { let membership = current.nt_desktop.lock().clone(); membership };
    if let Ok(hwnd) = membership.resolve_root(&station) { return Some(hwnd); }
    let desktop = membership.identity(&station).ok()?;
    let payload = desktop.desktop()?;
    // A requester finding another thread mid-creation polls until that
    // process exists, then waits on it as its starter does; both bounded by
    // the starter's input-idle wait.
    let deadline = timekeeper::monotonic_ns().saturating_add(u64::from(policy::INPUT_IDLE_TIMEOUT_MS) * NS_PER_MS);
    loop {
        match payload.request_root(&current.thread_group) {
            RootRequest::Root(hwnd) => return Some(hwnd),
            // The desktop process asks before creating the window it would
            // wait for: answered with none, never a second desktop process.
            RootRequest::Starting => return None,
            RootRequest::Wait(Some(group)) => { let _ = super::drag::wait_group_input_idle(group, policy::INPUT_IDLE_TIMEOUT_MS); break; }
            RootRequest::Wait(None) => {
                let now = timekeeper::monotonic_ns();
                if now >= deadline { break; }
                // SAFETY: sleep_uninterruptible_until parks the calling NT
                // thread with no lock held; the payload is re-read on wake.
                unsafe { sched::live::sleep_uninterruptible_until(now.saturating_add(policy::STARTING_POLL_NS), timekeeper::monotonic_ns); }
            }
            RootRequest::Launch => {
                match launch::start_for_current() {
                    Some(group) => { payload.launch_started(&group); let _ = super::drag::wait_group_input_idle(group, policy::INPUT_IDLE_TIMEOUT_MS); }
                    None => payload.launch_abandoned(),
                }
                break;
            }
        }
    }
    establish_root(&desktop)
}

/// The window `task`'s desktop already has; never starts the desktop
/// process. # C: O(1)
pub(crate) fn existing_root_of(task: &sched::Task) -> Option<ipc::win32_window::WindowId> {
    let station = { let station = task.thread_group.nt_window_station.lock().clone(); station? };
    let membership = { let membership = task.nt_desktop.lock().clone(); membership };
    membership.resolve_root(&station).ok().and_then(ipc::win32_window::WindowId::from_raw)
}

/// The calling thread's desktop window as its desktop has it now, zero for
/// none; never starts the desktop process. # C: O(1)
pub(crate) fn existing_root_for_current() -> u64 {
    sched::live::current().and_then(|task| existing_root_of(&task)).map_or(0, |root| u64::from(root.raw()))
}

/// Whether `hwnd` is the calling thread's desktop window as its desktop has
/// it now; never starts the desktop process. # C: O(1)
pub(crate) fn is_desktop_window_for_current(hwnd: u32) -> bool {
    hwnd != 0 && sched::live::current().and_then(|task| existing_root_of(&task)).is_some_and(|root| root.raw() == hwnd)
}

/// Adopt `hwnd`, a window of the calling process just created with the
/// desktop class and no parent, as its desktop's window when the desktop has
/// none: its thread then owns the desktop window every attached process
/// resolves, and the host display never shows it. # C: O(N_windows)
/// # Ctx: NT syscall work fn, before the window is published, no GUI lock held
pub(crate) fn adopt_for_current(hwnd: u64) -> bool {
    let Some(window) = super::valid_window(hwnd) else { return false; };
    let Some(current) = sched::live::current().filter(|task| task.is_nt_personality()) else { return false; };
    let desktop_class = super::access::with_state(|state| state.get(window).is_some_and(|record|
        record.class_atom == Some(ipc::win32_window::DESKTOP_CLASS_ATOM) && record.parent.is_none() && !record.message_only)).unwrap_or(false);
    if !desktop_class { return false; }
    let Some(station) = current.thread_group.nt_window_station.lock().clone() else { return false; };
    let membership = { let membership = current.nt_desktop.lock().clone(); membership };
    let Some(payload) = membership.identity(&station).ok().and_then(|desktop| desktop.desktop()) else { return false; };
    if !payload.adopt_root(window.raw(), &current.thread_group) { return false; }
    super::access::with_state_mut(|state| state.set_desktop_root(window).is_ok()).unwrap_or(false)
}

/// The message-only top window of the calling thread's desktop, established
/// on first use from the same server block as the desktop window.
/// # C: O(1); # Sleeps: no
pub(crate) fn resolve_message_for_current() -> Option<u32> {
    let current = sched::live::current().filter(|task| task.is_nt_personality())?;
    let station = { let station = current.thread_group.nt_window_station.lock().clone(); station? };
    let membership = { let membership = current.nt_desktop.lock().clone(); membership };
    if let Ok(hwnd) = membership.resolve_message_root(&station) { return Some(hwnd); }
    let desktop = membership.identity(&station).ok()?;
    let payload = desktop.desktop()?;
    let hwnd = handle_space::desktop_handle(SERVER_HANDLES.fetch_add(1, Ordering::Relaxed));
    if hwnd == 0 { return None; }
    payload.publish_message_root(hwnd).ok()
}

/// Name this desktop's window if it has none. A caller that loses the race is
/// answered with the handle the winner established, so one desktop still has
/// one desktop window. # C: O(1)
fn establish_root(desktop: &NtObject) -> Option<u32> {
    let payload = desktop.desktop()?;
    if let Ok(root) = payload.root() { return Some(root.hwnd()); }
    let hwnd = handle_space::desktop_handle(SERVER_HANDLES.fetch_add(1, Ordering::Relaxed));
    if hwnd == 0 { return None; }
    payload.publish_root(hwnd).ok()
}

/// Desktop HWND for NtUserGetDesktopWindow; zero only when the calling thread
/// is attached to no desktop at all. # C: O(1); # Sleeps: no
pub(crate) fn window_for_current() -> u64 {
    resolve_for_current().map(u64::from).unwrap_or(0)
}


/// No NT process creation on this architecture (KI-0713): no desktop process
/// starts, and the requester forces the thread-less desktop window.
#[cfg(not(target_arch = "x86_64"))]
mod launch {
    pub(crate) fn start_for_current() -> Option<alloc::sync::Arc<sched::thread_group::ThreadGroup>> { None }
}
