// Installed bottom-half gate for crates below `sched` in the dependency order.
//
// A lock shared with NET_RX must be taken with bottom halves disabled in
// process context (`spin_lock_bh`). `SchedBh` is that gate, but crates `sched`
// itself depends on cannot name it. `InstalledBh` forwards to the pair `sched`
// installs once on the boot CPU before any softirq can run; before that it is
// a no-op, which is exact because no softirq exists yet to exclude.

use core::sync::atomic::{AtomicPtr, Ordering};

use crate::BhGate;

/// The `local_bh_disable`/`local_bh_enable` pair `sched` provides.
pub struct BhHooks {
    /// Raise this CPU's BH-disable count.
    pub disable: unsafe fn(),
    /// Drop it and drain softirqs that became pending.
    pub enable: unsafe fn(),
}

static HOOKS: AtomicPtr<BhHooks> = AtomicPtr::new(core::ptr::null_mut());

/// Install the bottom-half pair. Boot CPU, once, before secondary CPUs start
/// and before any `InstalledBh` lock is held: a guard spanning the install
/// would enable without having disabled.
/// # SAFETY: `hooks` must implement `BhGate::disable`/`enable` exactly.
/// # C: O(1)
pub unsafe fn install_bh_hooks(hooks: &'static BhHooks) {
    HOOKS.store(hooks as *const BhHooks as *mut BhHooks, Ordering::Release);
}

#[inline]
fn hooks() -> Option<&'static BhHooks> {
    // SAFETY: HOOKS is null or a `&'static BhHooks` stored by install_bh_hooks.
    unsafe { HOOKS.load(Ordering::Acquire).as_ref() }
}

/// `spin_lock_bh` gate forwarding to the installed pair.
pub struct InstalledBh;

impl BhGate for InstalledBh {
    /// # C: O(1)
    unsafe fn disable() {
        // SAFETY: forwards the caller's pairing contract to the installed gate.
        if let Some(h) = hooks() { unsafe { (h.disable)() } }
    }
    /// # C: O(1) + drain
    unsafe fn enable() {
        // SAFETY: forwards the caller's pairing contract to the installed gate.
        if let Some(h) = hooks() { unsafe { (h.enable)() } }
    }
}
