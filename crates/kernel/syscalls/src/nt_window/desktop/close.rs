//! The desktop close (`31fl§6`): the desktop process alone keeps no desktop
//! alive. When the last other process detaches, a close is armed; after the
//! grace period, unless a process attached meanwhile, the desktop's name is
//! removed so no process can open it again and its window is posted
//! `WM_CLOSE`, on which the desktop process ends its message loop and exits.
//! Its own detach is then the desktop's last, retiring the display connection.
use alloc::{boxed::Box, sync::Arc};
use core::time::Duration;
use sched::{nt_object::NtObject, thread_group::ThreadGroup};
use crate::nt_desktop_process as policy;

/// The worker that runs a due close.
const CLOSE_CPU: usize = 0;

/// One armed close, owned by the delayed work until it runs.
struct Pending { desktop: Arc<NtObject>, generation: u64 }

/// Canonical process final exit (`sched::live::set_desktop_detach_hook`):
/// the process's window classes go, detach from the desktop and its display
/// connections, consult the desktop close, then the server shutdown.
/// # C: O(bindings^2 + classes); # Ctx: process exit, no GUI lock
pub fn process_exit(group: &Arc<ThreadGroup>) {
    crate::nt_window::release_process_classes(group);
    if let Some(left) = crate::nt_compositor::disconnect(group) { after_detach(&left, group); }
    crate::nt_system_process::kernel::process_exit(group);
}

/// `leaving` has finished detaching from `left`: arm the close when only the
/// desktop process remains. A close the delayed-work table cannot hold is
/// disarmed, as a close timer that cannot be created never fires.
/// # C: O(1); # Ctx: process exit, no membership, registry or GUI lock held
pub(crate) fn after_detach(left: &Arc<NtObject>, leaving: &Arc<ThreadGroup>) {
    let Some(payload) = left.desktop() else { return; };
    let Some(generation) = sched::nt_object::close_after_detach(&payload, left, leaving) else { return; };
    let pending = Box::into_raw(Box::new(Pending { desktop: Arc::clone(left), generation }));
    if !sched::live::queue_delayed_work_on(CLOSE_CPU, run, pending as usize, timekeeper::monotonic_ns(), Duration::from_nanos(policy::CLOSE_GRACE_NS)) {
        // SAFETY: Box::from_raw takes back the Pending this function leaked
        // above; the refused work item never saw the pointer.
        let pending = unsafe { Box::from_raw(pending) };
        let _ = payload.close_due(pending.generation);
    }
}

/// The grace period ended. # C: O(N_namespace + N_nt_processes + N_windows); # Ctx: workqueue
fn run(arg: usize) {
    // SAFETY: Box::from_raw reclaims the Pending after_detach leaked for this
    // work item, which runs exactly once.
    let pending = unsafe { Box::from_raw(arg as *mut Pending) };
    let Some(payload) = pending.desktop.desktop() else { return; };
    if !payload.close_due(pending.generation) { return; }
    let _ = sched::nt_object::unlink_desktop(&pending.desktop);
    let Some(window) = payload.root().ok().and_then(|root| ipc::win32_window::WindowId::from_raw(root.hwnd())) else { return; };
    let _ = super::super::owner::post_to_owner(window, ipc::win32_window::WinMessage {
        hwnd: Some(window), message: ipc::win32_window::WM_CLOSE, wparam: 0, lparam: 0 });
}
