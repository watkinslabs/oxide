use super::{irqentry_exit_preempts, EntryKind};

const REQUESTED: bool = true;

/// The RT-wake case: an interrupt lands in preemptible kernel code of a
/// non-idle task while a reschedule is pending.
#[test]
fn an_irq_return_into_preemptible_kernel_code_preempts() {
    assert!(irqentry_exit_preempts(EntryKind::Irq, false, 0, false, REQUESTED));
}

#[test]
fn each_linux_guard_declines_preemption() {
    assert!(!irqentry_exit_preempts(EntryKind::Irq, false, 0, false, false), "no request");
    assert!(!irqentry_exit_preempts(EntryKind::Irq, true, 0, false, REQUESTED),
        "interrupted context had interrupts masked");
    assert!(!irqentry_exit_preempts(EntryKind::Irq, false, 1, false, REQUESTED),
        "non-zero preempt count");
    assert!(!irqentry_exit_preempts(EntryKind::Irq, false, crate::preempt::SOFTIRQ_OFFSET,
        false, REQUESTED), "serving a softirq");
    assert!(!irqentry_exit_preempts(EntryKind::Irq, false, 0, true, REQUESTED),
        "idle task carries Linux's PREEMPT_DISABLED count");
    assert!(!irqentry_exit_preempts(EntryKind::Exception, false, 0, false, REQUESTED),
        "exception and NMI-class exits do not preempt here");
}
