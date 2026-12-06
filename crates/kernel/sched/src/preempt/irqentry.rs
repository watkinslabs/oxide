//! Kernel-mode interrupt-return preemption: Linux `irqentry_exit_to_kernel_mode_preempt`
//! + `raw_irqentry_exit_cond_resched` as one arch-neutral decision.

/// The entry an architecture's exit path is returning from.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum EntryKind {
    /// A maskable device/timer/IPI interrupt (x86 vector >= 32, arm64 IRQ).
    Irq,
    /// Any exception, NMI-class entries included. Linux never preempts on an
    /// NMI-class exit (`irqentry_nmi_exit`); it does preempt on ordinary
    /// kernel exception returns (`#PF`, `el1_abort`), which are not yet a
    /// preemption point here.
    Exception,
}

/// Preempt the interrupted kernel context on this return?
///
/// Linux: skip when the interrupted context had interrupts masked
/// (`regs_irqs_disabled`), otherwise `if (!preempt_count() && need_resched())
/// preempt_schedule_irq()`. `idle` stands for the idle task's permanent
/// `PREEMPT_DISABLED` count, which Linux keeps and this kernel's idle loop
/// does not: the idle loop takes the request through its own `schedule()`.
/// # C: O(1)
pub fn irqentry_exit_preempts(kind: EntryKind, regs_irqs_off: bool, count: u32,
    idle: bool, requested: bool) -> bool {
    kind == EntryKind::Irq && !regs_irqs_off && count == 0 && !idle && requested
}

#[cfg(test)]
#[path = "irqentry/tests.rs"]
mod tests;
