//! Admission to the architecture's irreversible CPU-down IRQ tail.

/// Run the final idle/wake checks only after the outer interrupt, bottom
/// half and any interrupted lock owner have released their execution credits.
/// A nested return leaves HP_TAIL for the next eligible IRQ tail. The x86
/// dispatcher legitimately performs these checks on its IRQ stack. # C: O(1)
pub(super) fn ready(cpu: u32) -> bool {
    cpu::smp::offline_tail_requested(cpu) && sched::preempt::preempt_count() == 0
}

/// Resolve cancellation before removing capacity or disarming local hardware.
/// # C: O(1)
pub(super) fn begin_commit(cpu: u32) -> bool {
    if !cpu::smp::claim_offline_commit(cpu) { return false; }
    // SAFETY: the commit CAS transferred this transition to the target.
    if unsafe { cpu::smp::mark_offline(cpu) } { return true; }
    // SAFETY: the target still owns COMMITTING and has not disarmed hardware.
    unsafe { cpu::smp::restore_offline_refusal_with(cpu, || {}); }
    false
}

#[cfg(test)]
mod tests {
    extern crate std;
    static TOPOLOGY: std::sync::Mutex<()> = std::sync::Mutex::new(());
    use super::*;
    use sched::preempt;

    #[test]
    fn nested_irq_return_preserves_cpu_down_until_outer_softirq_finishes() {
        let _serial = TOPOLOGY.lock().unwrap_or_else(|err| err.into_inner());
        const TARGET: u32 = 1;
        // SAFETY: this hosted controller owns the CPU topology for this request.
        unsafe { cpu::smp::mark_online(0); cpu::smp::mark_online(TARGET); }
        assert!(cpu::smp::request_offline(TARGET));

        // The idle task's softirq is interrupted by the CPU-down IPI.
        preempt::preempt_count_add(preempt::SOFTIRQ_OFFSET);
        preempt::irq_enter();
        assert!(cpu::smp::request_offline_tail(TARGET));
        preempt::irq_exit();
        let nested_admitted = ready(TARGET);
        let still_requested = cpu::smp::offline_tail_requested(TARGET);

        // The outer IRQ dispatcher has now completed its drain.
        sched::bh::softirq_tail_end();
        let outer_admitted = ready(TARGET);
        cpu::smp::cancel_offline(TARGET);
        cpu::smp::publish_cpu_offline(TARGET);
        cpu::smp::publish_cpu_offline(0);

        assert!(!nested_admitted, "nested return admitted play-dead inside a live softirq");
        assert!(still_requested, "inner return must leave the CPU-down request pending");
        assert!(outer_admitted, "outermost return must be able to complete CPU-down");
    }
    #[test]
    fn cancellation_after_outer_quiescence_prevents_cpu_down_commit() {
        let _serial = TOPOLOGY.lock().unwrap_or_else(|err| err.into_inner());
        const TARGET: u32 = 1;
        // SAFETY: the test owns the topology while running this request.
        unsafe { cpu::smp::mark_online(0); cpu::smp::mark_online(TARGET); }
        assert!(cpu::smp::request_offline(TARGET));
        assert!(cpu::smp::request_offline_tail(TARGET));
        assert!(ready(TARGET));

        // The remote sender cancels after the target sampled idle/wake state.
        cpu::smp::cancel_offline(TARGET);
        let admitted = begin_commit(TARGET);
        let has_capacity = cpu::smp::capacity_cpumask().contains(TARGET as usize);
        cpu::smp::publish_cpu_offline(TARGET);
        cpu::smp::publish_cpu_offline(0);

        assert!(!admitted, "a cancelled target entered the hardware teardown");
        assert!(has_capacity, "the cancelled target lost scheduler capacity");
    }

}
