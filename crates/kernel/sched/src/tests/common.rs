extern crate alloc;

use alloc::sync::Arc;
use crate::task::{SchedClass, SchedPolicy, Task};

pub(super) fn rt(tid: u32, prio: u8) -> Arc<Task> {
    Arc::new(Task::new(tid, "rt", SchedClass::Rt { prio, policy: SchedPolicy::Fifo }))
}

pub(super) fn normal(tid: u32, vruntime: u64, weight: u32) -> Arc<Task> {
    let t = Arc::new(Task::new(tid, "normal", SchedClass::Normal { weight }));
    t.sched.se.vruntime.store(vruntime, core::sync::atomic::Ordering::Release);
    t
}

pub(super) fn idle(tid: u32) -> Arc<Task> {
    Arc::new(Task::new(tid, "idle", SchedClass::Idle))
}

// Hosted runqueue, waiters, and task registry state all share CPU 0 and
// process-global statics; one lock must cover every test touching that state.
pub(crate) struct HostedGuard(#[allow(dead_code)] std::sync::MutexGuard<'static, ()>);

std::thread_local! { static HELD: core::cell::Cell<bool> = const { core::cell::Cell::new(false) }; }

impl Drop for HostedGuard {
    fn drop(&mut self) { HELD.with(|h| h.set(false)); }
}

pub(crate) fn hosted_global_test_lock() -> HostedGuard {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let guard = LOCK.lock().unwrap_or_else(|poisoned| {
        // A test that panicked under the lock may have left its runqueue installed,
        // which would fail every later install with a misleading double-init: drop
        // it so one failure reports as one failure.
        LOCK.clear_poison();
        // SAFETY: the lock is held (via the poisoned guard) and the panicked owner is gone; no kthread runs on the hosted CPU.
        unsafe { let _ = crate::live::runqueue::uninstall_global(); }
        poisoned.into_inner()
    });
    HELD.with(|h| h.set(true));
    HostedGuard(guard)
}

/// True when the calling thread holds the hosted global test lock; the
/// process-global installers assert it so an unserialised test fails by name.
pub(crate) fn hosted_global_test_lock_held() -> bool { HELD.with(|h| h.get()) }

/// The hosted lock plus a clean deadline world: the DL clock, the inactive and
/// replenishment queues and the bandwidth ledger are process-wide, so a test
/// that runs deadline entities must not inherit a predecessor's leftovers.
pub(crate) fn hosted_deadline_test_lock() -> HostedGuard {
    let guard = hosted_global_test_lock();
    crate::deadline::inactive::clear_for_tests();
    crate::deadline::replenish::clear_for_tests();
    crate::deadline::bw::init_default();
    crate::deadline::bw::DL_BW.release(crate::deadline::bw::DL_BW.total_bw());
    crate::deadline::clock::set_now_ns(0);
    guard
}

// Registry-specific spelling retained for existing test modules.
pub(crate) fn registry_test_lock() -> HostedGuard { hosted_global_test_lock() }

#[test]
fn the_hosted_lock_reports_ownership_to_the_installers() {
    assert!(!hosted_global_test_lock_held());
    {
        let _held = hosted_global_test_lock();
        assert!(hosted_global_test_lock_held());
    }
    assert!(!hosted_global_test_lock_held(), "dropping the guard releases the claim");
}

/// Positive control for the `install_global` guard: an unserialised install
/// is refused before it touches the shared slot, naming the missing lock.
#[test]
#[should_panic(expected = "without the global test lock")]
fn an_unserialised_runqueue_install_is_refused() {
    let idle = Arc::new(Task::new(0xffff_4036, "idle", SchedClass::Idle));
    // SAFETY: the guard under test panics before the slot is read or written.
    unsafe { crate::live::runqueue::install_global(crate::live::runqueue::Runqueue::new(0, idle)); }
}
