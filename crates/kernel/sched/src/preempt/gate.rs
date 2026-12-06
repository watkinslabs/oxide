// Scheduler→sync spinning-lock preemption bridge per `06§3.1`.

use super::preempt_disable;

/// The preempt pair every spinning lock in `sync` takes. The release half is
/// Linux `spin_unlock`'s `preempt_enable()`: under full preemption the
/// release that returns the count to zero with a pending request preempts.
static SPINLOCK_PREEMPT: sync::PreemptOps = sync::PreemptOps {
    disable: preempt_disable,
    enable: SPIN_RELEASE,
};

/// Hosted test threads share one modelled runqueue and have no CPU to switch;
/// a release there keeps the unchecked half, as every hosted release did
/// before kernel preemption existed. The preemption decision itself is the
/// ungated `preempt_enable` -> `preemptible` path.
#[cfg(target_os = "oxide-kernel")]
const SPIN_RELEASE: fn() = spin_preempt_enable;
#[cfg(not(target_os = "oxide-kernel"))]
const SPIN_RELEASE: fn() = super::preempt_enable_no_check;

/// # C: O(1) + O(log N) iff it preempts
#[cfg(target_os = "oxide-kernel")]
#[track_caller]
fn spin_preempt_enable() {
    // SAFETY: `preempt_enable` schedules only when `preemptible()` holds —
    // zero count, interrupts enabled — and its hook declines the idle task
    // and an uninstalled runqueue; those are the conditions under which
    // Linux's `spin_unlock` may preempt.
    unsafe { super::preempt_enable(); }
}

/// Install the gate after per-CPU state is live and before the first schedule.
/// # C: O(1)
pub fn install_spinlock_gate() {
    #[cfg(feature = "debug-preempt")]
    sync::preempt_gate::set_debug_cpu_hook(super::this_cpu);
    sync::set_preempt_ops(&SPINLOCK_PREEMPT);
}
