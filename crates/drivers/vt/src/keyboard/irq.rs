// Arch IRQ gate for keyboard state shared with the input core's hard-IRQ
// fan-out. The gates are no-ops outside the kernel target.

#[cfg(target_arch = "x86_64")]
type KbdIrq = hal_x86_64::X86IrqGate;
#[cfg(target_arch = "aarch64")]
type KbdIrq = hal_aarch64::ArmIrqGate;

pub(crate) type KbdLock<T> = sync::IrqSpinlock<T, sync::Tty, KbdIrq>;
