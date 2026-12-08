//! RCU softirq (`06§3.5`): the only context that invokes RCU callbacks. The
//! scheduler tick raises it while RCU has work (Linux `rcu_sched_clock_irq` ->
//! `rcu_pending` -> `invoke_rcu_core`); the handler advances the grace machine
//! and runs one throttled batch, re-raising while elapsed callbacks remain, so
//! the softirq restart gate hands a backlog to `ksoftirqd`. Sleepable
//! post-grace work leaves through `queue_rcu_work` onto the workqueue.

use alloc::boxed::Box;

/// Scheduler state for the batch throttle on this CPU.
struct SoftirqEnv;

impl sync::rcu_batch::CoreEnv for SoftirqEnv {
    fn need_resched(&self) -> bool { crate::preempt::need_resched() }
    fn idle(&self) -> bool {
        crate::live::runqueue::global().is_none_or(|rq| rq.curr_is_idle())
    }
    fn now_ns(&self) -> u64 { crate::live::timer_list::now_ns() }
}

/// `Slot::Rcu` handler (Linux `rcu_core_si`). # C: O(waiting) + O(batch)
/// # Ctx: softirq (IRQ tail or ksoftirqd); never sleeps
pub fn rcu_core_si() {
    if sync::rcu_core(&SoftirqEnv) { softirq::raise(softirq::Slot::Rcu); }
}

/// Scheduler-tick hook: raise RCU softirq on this CPU while callbacks or a
/// grace period are outstanding. Runs after the tick's quiescent-state report.
/// # C: O(1)
/// # Ctx: timer hardirq
pub fn clock_irq() {
    if sync::rcu_pending() { softirq::raise(softirq::Slot::Rcu); }
}

/// Process-context `invoke_rcu_core` (Linux `raise_softirq`): mark RCU
/// softirq pending here and wake this CPU's `ksoftirqd`, since no interrupt
/// tail is guaranteed soon. # C: O(1)
/// # Ctx: process
pub fn invoke_rcu_core() {
    let _pin = crate::preempt::PreemptGuard::new();
    softirq::raise(softirq::Slot::Rcu);
    if !crate::preempt::in_interrupt() { crate::live::ksoftirqd::wake_current(); }
}

fn run_rcu_work(arg: usize) {
    // SAFETY: `arg` is the Box leaked by `queue_rcu_work_hook`; the reserved
    // work entry runs exactly once, so this is the sole reconstruction.
    let f = unsafe { Box::from_raw(arg as *mut sync::RcuCallback) };
    (*f)();
}

/// `sync::queue_rcu_work` hand-off: one reserved workqueue entry per work, so
/// placement can never fail and the work runs in a kworker. # C: O(1)
/// # Ctx: RCU softirq; allocation-free placement is lock-free
pub fn queue_rcu_work_hook(f: sync::RcuCallback) {
    let arg = Box::into_raw(Box::new(f)) as usize;
    crate::live::workqueue::OneShotWork::new(run_rcu_work).schedule(arg);
}

/// Register the RCU softirq and route sync's core/work requests through it.
/// Boot, once, after ksoftirqd and the kworkers exist. # C: O(1)
pub fn init() {
    softirq::set_handler(softirq::Slot::Rcu, rcu_core_si);
    sync::set_core_hooks(invoke_rcu_core, queue_rcu_work_hook);
}
