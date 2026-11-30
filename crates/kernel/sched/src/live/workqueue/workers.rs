use super::pool::MAX_WORKERS_PER_CPU;
#[cfg(target_os = "oxide-kernel")]
use super::pool::{drain, pending_on, ACTIVE, WORKERS, WAIT, MANAGER_WAIT};
#[cfg(target_os = "oxide-kernel")]
use crate::live::wait_event_interruptible;
#[cfg(target_os = "oxide-kernel")]
use core::sync::atomic::Ordering;
#[cfg(target_os = "oxide-kernel")]
use cpu::MAX_CPUS;

/// Linux `worker_thread`: run queued items, yielding between batches so a
/// flood stays preemptible, then park until `queue_work` wakes us.
/// # C: O(queued work) per wake
#[cfg(target_os = "oxide-kernel")]
extern "C" fn kworker(arg: usize) -> ! {
    let my_cpu = if arg < MAX_CPUS { arg } else { 0 };
    loop {
        if let Some(me) = crate::live::current() {
            // SAFETY: no queue lock or work item is owned at loop head.
            unsafe { crate::live::kthread::park_if_requested(me); }
        }
        if pending_on(my_cpu) != 0 {
            // SAFETY: process-context kthread, IRQs enabled, no lock held —
            // exactly the context work items are promised.
            unsafe { drain(my_cpu); }
            // cond_resched(): draining a burst must stay preemptible.
            // SAFETY: running kthread, no lock held; schedule re-enqueues this
            // still-Runnable task.
            unsafe { crate::live::schedule(); }
            continue;
        }
        // Publish before testing the per-CPU queue predicate. `queue_work`
        // mutates the queue before waking, so the generic loop closes either
        // arrival ordering without a periodic missed-wake backstop.
        // SAFETY: running kthread in process context, with no queue lock held;
        // the generic loop owns publication, scheduling and cancellation.
        let _ = unsafe { wait_event_interruptible(&WAIT[my_cpu], || pending_on(my_cpu) != 0) };
    }
}

/// Compute the number of additional workers the pool can use. # C: O(1)
pub(super) fn worker_deficit(pending: usize, active: usize, workers: usize) -> usize {
    if pending == 0 || active < workers { return 0; }
    pending.min(MAX_WORKERS_PER_CPU.saturating_sub(workers))
}

#[cfg(target_os = "oxide-kernel")]
fn spawn_worker(cpu: usize) -> Result<(), crate::live::SpawnError> {
    if cpu >= MAX_CPUS || WORKERS[cpu].load(Ordering::Acquire) >= MAX_WORKERS_PER_CPU { return Ok(()); }
    let tid = crate::live::next_tid();
    // SAFETY: the manager runs only after this CPU has a live runqueue, and
    // kworker is the static process-context entrypoint pinned below.
    let arc = unsafe { crate::live::spawn_kernel_thread(tid, "kworker", kworker, cpu) }?;
    crate::live::update_affinity(&arc, Some(cpu::CpuMask::of(cpu)), None);
    arc.no_setaffinity.store(true, Ordering::Release);
    drop(arc);
    WORKERS[cpu].fetch_add(1, Ordering::Release);
    Ok(())
}

#[cfg(target_os = "oxide-kernel")]
extern "C" fn kworker_manager(arg: usize) -> ! {
    let cpu = if arg < MAX_CPUS { arg } else { 0 };
    loop {
        if let Some(me) = crate::live::current() {
            // SAFETY: manager loop head owns no workqueue lock.
            unsafe { crate::live::kthread::park_if_requested(me); }
        }
        let deficit = worker_deficit(pending_on(cpu), ACTIVE[cpu].load(Ordering::Acquire), WORKERS[cpu].load(Ordering::Acquire));
        for _ in 0..deficit { if spawn_worker(cpu).is_err() { break; } }
        // SAFETY: the manager owns no queue lock; work start and queue commit
        // publish before waking this list, closing the wait race.
        let _ = unsafe { wait_event_interruptible(&MANAGER_WAIT[cpu], || {
            worker_deficit(pending_on(cpu), ACTIVE[cpu].load(Ordering::Acquire), WORKERS[cpu].load(Ordering::Acquire)) != 0
        }) };
    }
}

/// Spawn one pinned worker and manager per online CPU. Boot, once, after AP
/// bring-up and per-CPU runqueue install. The manager grows its pool only when
/// running work has left queue items behind.
/// # C: O(N_cpus)
#[cfg(target_os = "oxide-kernel")]
pub fn spawn_kworkers() -> Result<(), crate::live::SpawnError> {
    super::incoming::install();
    let online = (cpu::smp::online_count() as usize).min(MAX_CPUS);
    for n in 0..online {
        // SAFETY: global_for is sound for any index; None unless CPU n is online + scheduling.
        if unsafe { crate::live::runqueue::global_for(n as u32) }.is_none() { continue; }
        spawn_worker(n)?;
        let tid = crate::live::next_tid();
        // SAFETY: boot path after install_default_runqueue + AP bring-up; the
        // manager is a static process-context entrypoint pinned below.
        let arc = unsafe { crate::live::spawn_kernel_thread(tid, "kworkermgr", kworker_manager, n) }?;
        crate::live::update_affinity(&arc, Some(cpu::CpuMask::of(n as usize)), None);
        // Linux `kthread_bind` -> PF_NO_SETAFFINITY (see ksoftirqd).
        arc.no_setaffinity.store(true, Ordering::Release);
        drop(arc);
    }
    Ok(())
}
