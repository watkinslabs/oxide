use core::marker::PhantomData;
use crate::{IrqGate, IrqGuard, LockClass, Spinlock};

/// Spinlock shared with interrupt handlers. Every acquisition saves local IRQ state.
pub struct IrqSpinlock<T, C: LockClass, I: IrqGate> {
    inner: Spinlock<T, C>,
    gate: PhantomData<fn() -> I>,
}

impl<T, C: LockClass, I: IrqGate> IrqSpinlock<T, C, I> {
    /// # C: O(1)
    #[cfg_attr(feature = "debug-lockdep", track_caller)]
    pub const fn new(value: T) -> Self {
        Self { inner: Spinlock::new(value), gate: PhantomData }
    }

    /// # C: O(contention) # Lk: self, IRQs off # Sleeps: no
    #[track_caller]
    pub fn lock(&self) -> IrqGuard<'_, T, C, I> {
        self.inner.lock_irqsave::<I>()
    }
}
