#[cfg(target_arch = "x86_64")]
type EvdevIrq = hal_x86_64::X86IrqGate;
#[cfg(target_arch = "aarch64")]
type EvdevIrq = hal_aarch64::ArmIrqGate;

pub(crate) type EvdevLock<T> = sync::IrqSpinlock<T, sync::TaskList, EvdevIrq>;
