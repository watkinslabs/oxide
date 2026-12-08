//! Periodic user/system samples and per-CPU tick totals.

use core::sync::atomic::{AtomicU64, Ordering};

mod adjusted;
pub(crate) use adjusted::PreviousCpuTime;

const N: usize = cpu::MAX_CPUS;

static USER: [AtomicU64; N] = [const { AtomicU64::new(0) }; N];
static SYS:  [AtomicU64; N] = [const { AtomicU64::new(0) }; N];
static IDLE: [AtomicU64; N] = [const { AtomicU64::new(0) }; N];

/// The CPU this code is running on (per-CPU base via gs/TPIDR). 0 off-target.
/// # C: O(1)
#[inline]
pub(crate) fn this_cpu() -> usize {
    #[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
    { use hal::CpuOps; (hal_x86_64::X86CpuOps::current_cpu() as usize).min(N - 1) }
    #[cfg(all(target_arch = "aarch64", target_os = "oxide-kernel"))]
    { use hal::CpuOps; (hal_aarch64::ArmCpuOps::current_cpu() as usize).min(N - 1) }
    #[cfg(not(target_os = "oxide-kernel"))]
    { 0 }
}

#[inline]
fn charge(task: &crate::Task, user: bool, delta: u64) {
    if delta == 0 { return; }
    if user { task.utime_ns.fetch_add(delta, Ordering::Relaxed); }
    else    { task.stime_ns.fetch_add(delta, Ordering::Relaxed); }
    task.thread_group.charge_cpu(user, delta);
    if crate::sched_enc::is_rt_class_policy(task.sched_policy_code()) {
        task.sched.rt.timeout.fetch_add(delta, Ordering::Relaxed);
    }
}

/// Settle the current execution slice before an ABI read or an exit snapshot.
/// # C: scheduler class update
#[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
pub fn settle_current_runtime() {
    let _pin = crate::preempt::PreemptGuard::new();
    let Some(rq) = crate::live::runqueue::global() else { return };
    let mut inner = rq.inner.lock_irqsave::<crate::live::runqueue::RqIrq>();
    let Some(task) = crate::live::current() else { return };
    crate::live::schedule::settle_running_for_change(task, &mut inner,
        crate::live::schedule::change_clock_now());
}

/// Sample the interrupted context once for a due accounting tick. Earlier wall
/// timer or wait deadlines may use this same hardware vector.
/// # C: O(1) plus expiring CPU timers
/// # Ctx: timer IRQ
#[cfg(target_os = "oxide-kernel")]
pub fn account_timer_irq(from_user: bool) {
    let tick = crate::timers::consume_accounting_tick();
    if tick {
        crate::live::preempt::task_tick();
        let cpu = this_cpu();
        crate::rcu::qs::tick(cpu, from_user, crate::preempt::preempt_count());
        crate::rcu::invoke::clock_irq();
        let idle = crate::live::runqueue::global().is_none_or(|rq| rq.curr_is_idle());
        let bucket = if from_user { &USER } else if idle { &IDLE } else { &SYS };
        bucket[cpu].fetch_add(1, Ordering::Relaxed);
        if let Some(t) = crate::live::current().filter(|_| !idle) {
            let delta = crate::posix_clock::TICK_NSEC;
            charge(t, from_user, delta);
            crate::cputime_trace::tick(t, from_user, delta);
        }
    } else {
        // A sub-tick CPU timer can expire against scheduler runtime. Settle
        // the slice without spending a scheduler quantum on this early IRQ.
        settle_current_runtime();
    }
    if let Some(t) = crate::live::current() { crate::timers::account_cpu_tick(t); }
}

/// `(user, system, idle)` accumulated ticks for CPU `cpu` — `/proc/stat`'s
/// `cpuN` line. # C: O(1)
pub fn snapshot_cpu(cpu: usize) -> (u64, u64, u64) {
    if cpu >= N { return (0, 0, 0); }
    (USER[cpu].load(Ordering::Relaxed),
     SYS[cpu].load(Ordering::Relaxed),
     IDLE[cpu].load(Ordering::Relaxed))
}

/// Aggregate `(user, system, idle)` summed over all CPUs — `/proc/stat`'s
/// `cpu` (no-suffix) line. # C: O(MAX_CPUS)
pub fn snapshot() -> (u64, u64, u64) {
    let (mut u, mut s, mut i) = (0u64, 0u64, 0u64);
    for c in 0..N {
        u += USER[c].load(Ordering::Relaxed);
        s += SYS[c].load(Ordering::Relaxed);
        i += IDLE[c].load(Ordering::Relaxed);
    }
    (u, s, i)
}
