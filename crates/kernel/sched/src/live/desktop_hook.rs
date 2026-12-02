// Process final detach from its NT desktop, driven by the scheduler's
// group-dead transition but owned above `sched`: the display connections a
// desktop holds live in `syscalls`, so the canonical exit transition reaches
// them through the same boot-installed function-pointer arrangement the
// keyring and controlling-terminal hooks use.

use alloc::sync::Arc;
use core::sync::atomic::{AtomicPtr, Ordering};
use crate::thread_group::ThreadGroup;

/// Final detach of a dead process from its default desktop, installed at boot.
pub type DesktopDetachFn = fn(&Arc<ThreadGroup>);

static DESKTOP_DETACH_HOOK: AtomicPtr<()> = AtomicPtr::new(core::ptr::null_mut());

/// # C: O(1)
pub fn set_desktop_detach_hook(f: DesktopDetachFn) {
    DESKTOP_DETACH_HOOK.store(f as *mut (), Ordering::Release);
}

/// Detach `group` from its desktop exactly once, at the group-dead transition
/// both exit paths (`exit(2)`/`exit_group(2)` and fatal-signal termination)
/// share. Without the hook installed (early boot, hosted) the membership is
/// released when the group drops.
/// # C: O(1) plus the installed hook
pub fn run_desktop_detach(group: &Arc<ThreadGroup>) {
    let p = DESKTOP_DETACH_HOOK.load(Ordering::Acquire);
    if p.is_null() { return; }
    // SAFETY: hook installed via set_desktop_detach_hook with the documented DesktopDetachFn signature; Acquire load pairs with the Release store in the setter; ptr is a valid 'static fn address.
    let f: DesktopDetachFn = unsafe { core::mem::transmute(p) };
    f(group);
}
