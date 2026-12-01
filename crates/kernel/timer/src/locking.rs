#[cfg(all(not(test), target_os = "oxide-kernel", target_arch = "x86_64"))]
type Gate = hal_x86_64::X86IrqGate;
#[cfg(all(not(test), target_os = "oxide-kernel", target_arch = "aarch64"))]
type Gate = hal_aarch64::ArmIrqGate;
#[cfg(all(not(test), not(target_os = "oxide-kernel")))]
type Gate = sync::NoopIrq;
#[cfg(test)]
type Gate = crate::tests::locking::TestIrq;

pub(super) type OneShotLock<T> = sync::IrqSpinlock<T, sync::Timer, Gate>;
