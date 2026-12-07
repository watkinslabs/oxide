//! Tick-time quiescent states. Read side is `preempt_disable`, so a timer
//! tick that interrupted user mode, or kernel code holding no preempt or
//! softirq level, interrupted a CPU outside every read-side section. Without
//! this a CPU running one task that never blocks (a user-mode loop, or a
//! retained current) never context-switches and never reports a QS, so
//! every grace period stalls behind it.

use core::sync::atomic::{AtomicU32, Ordering};

use crate::preempt::HARDIRQ_OFFSET;

/// Marks a tick that interrupted user mode in [`TICK_CTX`].
pub const TICK_FROM_USER: u32 = 1 << 31;

/// Last accounting tick's interrupted context per CPU: [`TICK_FROM_USER`] |
/// preempt count seen inside the tick. Read by the stall report.
static TICK_CTX: [AtomicU32; cpu::MAX_CPUS] = [const { AtomicU32::new(0) }; cpu::MAX_CPUS];

/// Did a tick taken with `count` (inside its own hardirq level) interrupt a
/// quiescent context? `count == HARDIRQ_OFFSET` means only the tick's own
/// level is held: no preempt-disable, no softirq, no nested hardirq.
/// # C: O(1)
pub fn tick_is_qs(from_user: bool, count: u32) -> bool {
    from_user || count == HARDIRQ_OFFSET
}

/// Accounting-tick hook: record the interrupted context and report a QS
/// when it was quiescent.
/// # C: O(1)
/// # Ctx: timer hardirq
pub fn tick(cpu: usize, from_user: bool, count: u32) { tick_with(cpu, from_user, count, sync::note_qs) }

/// [`tick`] with the QS reporter supplied (hosted tests observe it).
/// # C: O(1)
pub fn tick_with(cpu: usize, from_user: bool, count: u32, note_qs: impl FnOnce()) {
    if let Some(slot) = TICK_CTX.get(cpu) {
        slot.store(if from_user { TICK_FROM_USER } else { 0 } | count, Ordering::Relaxed);
    }
    if tick_is_qs(from_user, count) { note_qs(); }
}

/// `cpu`'s last recorded tick context. # C: O(1)
pub fn last_tick(cpu: usize) -> u32 {
    TICK_CTX.get(cpu).map_or(0, |s| s.load(Ordering::Relaxed))
}
