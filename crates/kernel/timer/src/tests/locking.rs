use core::cell::Cell;
use sync::IrqGate;
use crate::{CANCELLED_ONESHOTS, ONESHOTS};

std::thread_local! {
    static ENABLED: Cell<bool> = const { Cell::new(true) };
    static PENDING: Cell<Option<fn()>> = const { Cell::new(None) };
}

pub(crate) struct TestIrq;

impl IrqGate for TestIrq {
    unsafe fn save_disable() -> u64 { ENABLED.with(|state| u64::from(state.replace(false))) }
    unsafe fn save_enable() -> u64 { ENABLED.with(|state| u64::from(state.replace(true))) }
    unsafe fn restore(flags: u64) {
        ENABLED.with(|state| state.set(flags != 0));
        if flags != 0 {
            let pending = PENDING.with(Cell::take);
            if let Some(handler) = pending {
                ENABLED.with(|state| state.set(false));
                handler();
                assert!(!ENABLED.with(Cell::get), "timer unlocked with IRQs enabled inside the handler");
                ENABLED.with(|state| state.set(true));
            }
        }
    }
}

fn interrupt_arm() {
    let id = crate::register_oneshot(10, 0, |_| {});
    assert!(crate::unregister_oneshot(id));
    assert!(!crate::unregister_oneshot(id));
}

#[test]
fn interrupt_arm_and_cancel_wait_for_timer_unlock() {
    let _wheel = super::claim_wheel();
    {
        let _queue = ONESHOTS.lock();
        assert!(!ENABLED.with(Cell::get));
        PENDING.with(|pending| pending.set(Some(interrupt_arm)));
    }
    assert!(PENDING.with(|pending| pending.get().is_none()));
    {
        let _cancelled = CANCELLED_ONESHOTS.lock();
        assert!(!ENABLED.with(Cell::get));
        PENDING.with(|pending| pending.set(Some(interrupt_arm)));
    }
    assert!(PENDING.with(|pending| pending.get().is_none()));
    assert!(ENABLED.with(Cell::get));
}

#[test]
fn oneshot_callback_and_drop_can_reenter_after_irq_restore() {
    let _wheel = super::claim_wheel();
    let drop_arg = |_| {
        assert!(ENABLED.with(Cell::get));
        assert_eq!(crate::next_deadline_ns(0), None);
        super::B.fetch_add(1, super::Ordering::Relaxed);
    };
    let cancelled = crate::register_oneshot_owned(5, 0, |_, _| unreachable!(), drop_arg);
    assert!(crate::unregister_oneshot(cancelled));
    crate::register_oneshot_owned(10, 0, |_, _| {
        assert!(ENABLED.with(Cell::get));
        interrupt_arm();
        super::A.fetch_add(1, super::Ordering::Relaxed);
    }, drop_arg);
    crate::run_due(10);
    assert_eq!(super::A.load(super::Ordering::Relaxed), 1);
    assert_eq!(super::B.load(super::Ordering::Relaxed), 2);
}
