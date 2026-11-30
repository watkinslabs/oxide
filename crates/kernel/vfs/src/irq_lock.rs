//! IRQ-safe access to VFS state shared with interrupt-context final puts.

pub(crate) struct IrqLock<T, C: sync::LockClass>(sync::Spinlock<T, C>);

impl<T, C: sync::LockClass> IrqLock<T, C> {
    /// # C: O(1)
    pub(crate) const fn new(value: T) -> Self { Self(sync::Spinlock::new(value)) }

    /// # C: O(contention + operation)
    pub(crate) fn with<R>(&self, op: impl FnOnce(&mut T) -> R) -> R {
        #[cfg(all(target_os = "oxide-kernel", target_arch = "aarch64"))]
        let mut guard = self.0.lock_irqsave::<hal_aarch64::ArmIrqGate>();
        #[cfg(all(target_os = "oxide-kernel", target_arch = "x86_64"))]
        let mut guard = self.0.lock_irqsave::<hal_x86_64::X86IrqGate>();
        #[cfg(not(target_os = "oxide-kernel"))]
        let mut guard = self.0.lock();
        op(&mut guard)
    }
}
