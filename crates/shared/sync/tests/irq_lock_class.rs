#![cfg(feature = "debug-lockdep")]

use core::sync::atomic::{AtomicU16, Ordering};
use sync::{lock_order, IrqSpinlock, NoopIrq, TaskList};

type Lock = IrqSpinlock<(), TaskList, NoopIrq>;
static OBSERVED: AtomicU16 = AtomicU16::new(0);

fn class(lock: &Lock) -> u16 {
    let _guard = lock.lock();
    OBSERVED.load(Ordering::Relaxed)
}

#[test]
fn irq_shared_locks_preserve_the_declaration_class() {
    fn per_device() -> Lock { Lock::new(()) }
    lock_order::set_hook(|event| {
        if let lock_order::Event::Acquire { class, .. } = event {
            OBSERVED.store(class, Ordering::Relaxed);
        }
    });
    let registry = Lock::new(());
    let a = per_device();
    let b = per_device();
    assert_eq!(class(&a), class(&b));
    assert_ne!(class(&registry), class(&a));
}
