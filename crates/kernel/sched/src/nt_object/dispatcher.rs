//! NT dispatcher lock. A select tests and satisfies its objects in one step
//! under it (`select`), with no signal removed in between. Raising a signal (set, release, post, timer
//! expiry) never invalidates a ready test, so only signal-removing operations
//! take this lock: consuming waits, event reset and pulse completion, timer
//! re-arm and cancel. The lock is a leaf: nothing else is locked or woken
//! while it is held.

use sync::{NtDispatcher, Spinlock};

#[cfg(all(target_os = "oxide-kernel", target_arch = "x86_64"))]
type Irq = hal_x86_64::X86IrqGate;
#[cfg(all(target_os = "oxide-kernel", target_arch = "aarch64"))]
type Irq = hal_aarch64::ArmIrqGate;
#[cfg(not(target_os = "oxide-kernel"))]
type Irq = sync::NoopIrq;

static DISPATCHER: Spinlock<(), NtDispatcher> = Spinlock::new(());

/// Hold the dispatcher lock for one signal-removing step. # C: O(1)
/// # Lk: NtDispatcher (leaf, irqsave)
pub(super) fn lock() -> sync::IrqGuard<'static, (), NtDispatcher, Irq> { DISPATCHER.lock_irqsave::<Irq>() }

