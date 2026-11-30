#[cfg(all(not(test), target_arch = "x86_64"))]
type InputIrq = hal_x86_64::X86IrqGate;
#[cfg(all(not(test), target_arch = "aarch64"))]
type InputIrq = hal_aarch64::ArmIrqGate;
#[cfg(test)]
type InputIrq = crate::tests::locking::TestIrq;

pub(crate) type InputLock<T> = sync::IrqSpinlock<T, sync::TaskList, InputIrq>;
