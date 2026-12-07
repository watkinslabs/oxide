/// The decision behind the intermittent ~5s boot freeze: releasing a
/// `lock_bh` guard inside an irqsave section must NOT drain, however
/// pending and outermost the softirq state is.
#[test]
fn no_drain_while_irqs_are_masked() {
    let _state = own_softirq_state();
    assert!(!bh_enable_may_drain(false, true, true, true));
}

/// Positive control for the guard itself: with IRQs on, the same state
/// drains — remove the `!irqs_off` conjunct and the first assertion here
/// goes red while this one keeps passing.
#[test]
fn drains_when_outermost_pending_and_irqs_on() {
    let _state = own_softirq_state();
    assert!(bh_enable_may_drain(false, false, true, true));
    assert!(!bh_enable_may_drain(true, false, true, true), "hard-IRQ tail owns the drain");
    assert!(!bh_enable_may_drain(false, false, false, true), "nested disable defers");
    assert!(!bh_enable_may_drain(false, false, true, false), "nothing pending");
}

use alloc::sync::Arc;
use super::*;
use crate::preempt;
use std::sync::{Barrier, Mutex, MutexGuard};

static SOFTIRQ_STATE: Mutex<()> = Mutex::new(());

// The pending mask and handler table are process-wide in the hosted build and
// any bh-enable drains them: every test in this module owns them, and holds the
// hosted global lock so a locked test elsewhere cannot raise or drain alongside.
fn own_softirq_state() -> (crate::tests::common::HostedGuard, MutexGuard<'static, ()>) {
    let hosted = crate::tests::common::hosted_global_test_lock();
    match SOFTIRQ_STATE.lock() {
        Ok(guard) => (hosted, guard),
        Err(poisoned) => { SOFTIRQ_STATE.clear_poison(); (hosted, poisoned.into_inner()) }
    }
}

#[test]
fn bh_disable_enable_balances_and_marks_in_interrupt() {
    let _state = own_softirq_state();
    preempt::_test_reset();
    assert_eq!(preempt::preempt_count(), 0);
    local_bh_disable();
    assert_eq!(preempt::softirq_count(), preempt::SOFTIRQ_DISABLE_OFFSET);
    // bh-disabled counts as in_interrupt (Linux) and blocks resched.
    assert!(preempt::in_interrupt());
    assert!(!preempt::in_serving_softirq()); // even field = disabled, not serving
    // SAFETY: pairs the disable above; host test, schedule hook null.
    unsafe { local_bh_enable(); }
    assert_eq!(preempt::preempt_count(), 0);
    assert!(!preempt::in_interrupt());
}

#[test]
fn do_softirq_bails_when_in_interrupt() {
    let _state = own_softirq_state();
    preempt::_test_reset();
    // Simulate "already serving a softirq" on this CPU.
    preempt::preempt_count_add(preempt::SOFTIRQ_OFFSET);
    assert!(preempt::in_serving_softirq());
    // do_softirq must see in_interrupt and return without touching the count.
    // SAFETY: host test; re-entry guard path, no drain.
    unsafe { do_softirq(); }
    assert_eq!(preempt::softirq_count(), preempt::SOFTIRQ_OFFSET);
    preempt::preempt_count_sub(preempt::SOFTIRQ_OFFSET);
    assert_eq!(preempt::preempt_count(), 0);
}

/// A hard-IRQ handler that bh-disables to touch a softirq-shared lock must
/// not drain softirq work when it re-enables: the drain belongs to the IRQ
/// tail, which runs once the handler returns.
#[test]
fn enable_from_hard_irq_defers_the_drain_to_the_irq_tail() {
    static RAN: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
    fn handler() { RAN.fetch_add(1, core::sync::atomic::Ordering::Relaxed); }
    let _state = own_softirq_state();
    preempt::_test_reset();
    RAN.store(0, core::sync::atomic::Ordering::Relaxed);
    softirq::set_handler(softirq::Slot::Tasklet, handler);
    preempt::preempt_count_add(preempt::HARDIRQ_OFFSET);
    local_bh_disable();
    softirq::raise(softirq::Slot::Tasklet);
    // SAFETY: pairs the disable above; host test in simulated IRQ context.
    unsafe { local_bh_enable(); }
    assert_eq!(RAN.load(core::sync::atomic::Ordering::Relaxed), 0);
    assert!(softirq::pending(), "work stays pending for the IRQ tail");
    preempt::preempt_count_sub(preempt::HARDIRQ_OFFSET);
    // Out of interrupt context the same enable does drain it.
    local_bh_disable();
    // SAFETY: pairs the disable above; process context, no lock held.
    unsafe { local_bh_enable(); }
    assert_eq!(RAN.load(core::sync::atomic::Ordering::Relaxed), 1);
    softirq::clear_handler(softirq::Slot::Tasklet);
    preempt::_test_reset();
}

fn corrupt_preempt_count() { preempt::preempt_count_set(0); }

#[test]
fn handler_count_violation_is_repaired_before_outer_softirq_exit() {
    let _state = own_softirq_state();
    preempt::_test_reset();
    softirq::set_handler(softirq::Slot::Tasklet, corrupt_preempt_count);
    softirq::raise(softirq::Slot::Tasklet);
    // SAFETY: hosted process-context drain; handler deliberately models a
    // schedule-bug recovery that returned with its softirq count cleared.
    unsafe { do_softirq_process(); }
    assert_eq!(preempt::preempt_count(), 0);
    softirq::clear_handler(softirq::Slot::Tasklet);
    preempt::_test_reset();
}

#[test]
fn bh_guard_raii_balances() {
    let _state = own_softirq_state();
    preempt::_test_reset();
    {
        let _bh = BhGuard::new();
        assert_eq!(preempt::softirq_count(), preempt::SOFTIRQ_DISABLE_OFFSET);
    }
    assert_eq!(preempt::preempt_count(), 0);
}

#[test]
fn spin_lock_bh_owns_both_accounting_credits() {
    let _state = own_softirq_state();
    preempt::_test_reset();
    preempt::install_spinlock_gate();
    let lock = sync::Spinlock::<(), sync::Buddy>::new(());
    {
        let _guard = lock.lock_bh::<SchedBh>();
        assert_eq!(preempt::preempt_count(), preempt::SOFTIRQ_LOCK_OFFSET);
        assert_eq!(preempt::softirq_count(), preempt::SOFTIRQ_DISABLE_OFFSET);
    }
    assert_eq!(preempt::preempt_count(), 0);
}

#[test]
fn spin_unlock_bh_drains_with_only_the_serving_credit() {
    static SEEN: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
    fn handler() { SEEN.store(preempt::preempt_count(), core::sync::atomic::Ordering::Relaxed); }
    let _state = own_softirq_state();
    preempt::_test_reset();
    softirq::set_handler(softirq::Slot::BlockIo, handler);
    let lock = sync::Spinlock::<(), sync::Buddy>::new(());
    {
        let _guard = lock.lock_bh::<SchedBh>();
        softirq::raise(softirq::Slot::BlockIo);
    }
    assert_eq!(SEEN.load(core::sync::atomic::Ordering::Relaxed), preempt::SOFTIRQ_OFFSET);
    assert_eq!(preempt::preempt_count(), 0);
    softirq::clear_handler(softirq::Slot::BlockIo);
}

#[test]
fn test_reset_does_not_erase_another_cpu_bh_nesting() {
    let _state = own_softirq_state();
    let disabled = Arc::new(Barrier::new(2));
    let reset = Arc::new(Barrier::new(2));
    let owner = {
        let disabled = disabled.clone();
        let reset = reset.clone();
        std::thread::spawn(move || {
            preempt::_test_reset();
            local_bh_disable();
            disabled.wait();
            reset.wait();
            assert_eq!(preempt::softirq_count(), preempt::SOFTIRQ_DISABLE_OFFSET);
            // SAFETY: pairs this thread's local_bh_disable; host hook null.
            unsafe { local_bh_enable(); }
        })
    };
    let resetter = std::thread::spawn(move || {
        disabled.wait();
        preempt::_test_reset();
        reset.wait();
    });
    owner.join().unwrap();
    resetter.join().unwrap();
}
