use alloc::string::String;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicU32, Ordering};
use sync::IrqGate;

use crate::{SchedClass, Task};

use super::hooks::RunStats;
use super::switch::{schedule_round, switch_pending, SchedMode};
use crate::live::runqueue::{global, install_global, uninstall_global, Runqueue};

impl AsRef<hal::fault_reentry::FaultState> for Task {
    fn as_ref(&self) -> &hal::fault_reentry::FaultState { &self.core.fault_reentry }
}

#[cfg(target_os = "oxide-kernel")]
fn fault_owner() -> Option<hal::fault_reentry::TaskOwner> {
    use crate::live::runqueue::RqIrq;
    // SAFETY: IRQ exclusion stabilizes the local runqueue from CPU lookup
    // through cloning its current reference. The returned pin survives migration.
    unsafe {
        let flags = RqIrq::save_disable();
        core::sync::atomic::compiler_fence(Ordering::SeqCst);
        let task = global().map(|rq| rq.current_arc() as hal::fault_reentry::TaskOwner);
        core::sync::atomic::compiler_fence(Ordering::SeqCst);
        RqIrq::restore(flags);
        task
    }
}

/// Counters incremented by the schedule paths. Hosted-test access
/// via the `RunStats` snapshot returned from teardown.
pub(super) static VOLUNTARY: AtomicU32 = AtomicU32::new(0);

/// Build the per-CPU idle Task per `13§2` invariant 7. v1 idle
/// doubles as the boot anchor: its `arch_ctx` is left zeroed,
/// so the first `Context::switch(prev=idle, next=kthreadN)` from
/// the boot path saves boot's live registers into idle's
/// `arch_ctx`. When every other kthread is `done` and the picker
/// falls through to idle, the matching switch loads those saved
/// regs and resumes in boot - the smoke harness exits cleanly.
///
/// A future "real production idle" (hlt-loop kthread) lives behind
/// the same slot once full process scheduling lands; the boot-
/// anchor flavor is sufficient for v1's smoke-driven runqueue.
fn build_idle_task(cpu: u16) -> Arc<Task> {
    crate::task::dup::new_kthread_arc(cpu as u32 * 0x1_0000, "idle", SchedClass::Idle)
}

/// Build and publish the large runqueue value in its own boot-stack frame.
/// # SAFETY: caller owns this CPU's uninitialized runqueue slot.
/// # C: O(RT_PRIO_COUNT)
#[inline(never)]
unsafe fn build_and_install_runqueue(cpu: u16, idle: Arc<Task>) {
    let rq = Runqueue::new(cpu, idle);
    // SAFETY: forwarded from the caller; this is the first slot publication.
    unsafe { install_global(rq); }
}

/// Install the per-CPU runqueue and its idle task. Must run before
/// any `spawn_kernel_thread` / `schedule()`.
/// # SAFETY: caller is the boot path; allocator up; single-CPU
/// pre-init; no kthread or IRQ has yet observed `GLOBAL`.
/// # C: O(1)
/// # Ctx: pre-init, IRQ-off, single-CPU
pub unsafe fn install_default_runqueue() {
    if global().is_some() { return; }
    let cpu = {
        use hal::CpuOps;
        #[cfg(target_arch = "x86_64")]
        { hal_x86_64::X86CpuOps::current_cpu() as u16 }
        #[cfg(target_arch = "aarch64")]
        { hal_aarch64::ArmCpuOps::current_cpu() as u16 }
    };
    #[cfg(target_os = "oxide-kernel")]
    hal::fault_reentry::set_current_owner(fault_owner);
    let idle = build_idle_task(cpu);
    // SAFETY: per fn contract; first writer wins; we just confirmed `global().is_none()`.
    unsafe { build_and_install_runqueue(cpu, idle); }
    // SAFETY: install_default_runqueue is the per-CPU bring-up path; preempt_enable hook is read at every decrement-to-zero with appropriate barriers via the count atomic.
    unsafe { crate::preempt::set_schedule_hook(schedule_hook_trampoline); }
    // Crates below `sched` take softirq-shared locks through `InstalledBh`;
    // install its pair here, on the boot CPU before any softirq exists.
    // SAFETY: SchedBh is the canonical spin_lock_bh gate.
    unsafe { sync::install_bh_hooks(&SCHED_BH_HOOKS); }
    #[cfg(feature = "debug-smp")]
    {
        sync::set_spin_owner_hook(smp_spin_owner);
        sync::set_spin_warn_hook(smp_spin_warn);
    }
    // `register_timers`'s body wires kernel-only tick owners (cgroup bandwidth,
    // orphan reap, RCU drain, mount expiry), so it exists only on the kernel
    // target; a hosted runqueue install has no timer subsystem to register with.
    #[cfg(target_os = "oxide-kernel")]
    crate::register_timers();
}

/// `SchedBh` as the installable pair `sync::InstalledBh` forwards to.
static SCHED_BH_HOOKS: sync::BhHooks = sync::BhHooks {
    disable: <crate::bh::SchedBh as sync::BhGate>::disable,
    enable: <crate::bh::SchedBh as sync::BhGate>::enable,
};

/// `debug-smp` spin-stall reporter installed into `sync`: emit a [SMP-STALL]
/// banner naming the lock class and instance, its recorded owner, the waiter,
/// spin count, and CPU. # C: O(1)
#[cfg(feature = "debug-smp")]
fn smp_spin_owner() -> u64 { current().map_or(0, |t| t.tid as u64) }

/// Report a spinlock whose owner has prevented forward progress. The address
/// identifies a dynamic lock instance, while both tids correlate the report
/// with the watchdog's task dump. # C: O(1)
#[cfg(feature = "debug-smp")]
fn smp_spin_warn(rank: u16, lock: usize, owner: u64, iters: u64) {
    klog::write_raw(b"[SMP-STALL] lock_class_rank=");
    klog::write_dec_u64(rank as u64);
    klog::write_raw(b" lock=");
    klog::write_hex_u64(lock as u64);
    klog::write_raw(b" owner_tid=");
    klog::write_dec_u64(owner);
    klog::write_raw(b" waiter_tid=");
    klog::write_dec_u64(smp_spin_owner());
    klog::write_raw(b" spin_iters=");
    klog::write_dec_u64(iters);
    klog::write_raw(b" cpu=");
    klog::write_dec_u64(super::active_mm::sched_current_cpu() as u64);
    klog::write_raw(b"\n");
    // Name what the owner is doing, not just who it is: every CPU dumps its
    // interrupted frame chain through IF=0 (the reference's lock-timeout
    // report backtraces the holder the same way).
    crate::diag::nmi::backtrace_all();
}

/// Trampoline matching the `unsafe fn()` shape `crate::preempt` expects:
/// `preempt_enable` / `local_bh_enable` reaching zero with a pending request
/// is Linux `__preempt_schedule` -> `preempt_schedule`.
///
/// # SAFETY: caller (`preempt_enable`) asserts a safe schedule
/// point per `13§9`: zero count, interrupts enabled, task stack.
/// # C: O(log N) CFS pick + O(1) ctx switch
unsafe fn schedule_hook_trampoline() {
    // SAFETY: per fn contract; the preemptible test was made by the caller.
    unsafe { preempt_schedule(); }
}

/// Linux `preempt_schedule` -> `preempt_schedule_common`: preempt the
/// current task at a `preempt_enable` that returned the count to zero.
/// The idle task is excluded because Linux runs it with its own
/// `PREEMPT_DISABLED` count; its loop consumes the request in `schedule()`.
///
/// # SAFETY: caller observed `preemptible()` on the current task's stack.
/// # C: O(log N) per actual switch
pub unsafe fn preempt_schedule() {
    if !runqueue_active() || current_is_idle() { return; }
    loop {
        if switch_pending() { return; }
        super::provenance::schedule_entry();
        crate::preempt::preempt_disable();
        // SAFETY: the scheduler credit is held; interrupts are enabled and
        // the round restores the state it saves.
        unsafe { schedule_round(false, SchedMode::Preempt); }
        if !crate::preempt::should_resched() { break; }
    }
}

/// True when this CPU runs its idle task (Linux: the task whose count never
/// drops below `PREEMPT_DISABLED`).
/// # C: O(1)
fn current_is_idle() -> bool {
    global().is_some_and(|rq| {
        let cur = rq.current.load(Ordering::Acquire);
        // SAFETY: a non-null current is owned by this CPU's runqueue and
        // cannot be released while the caller still runs on it.
        !cur.is_null() && matches!(unsafe { &*cur }.sched_class(), SchedClass::Idle)
    })
}

/// Linux `irqentry_exit_to_kernel_mode_preempt` for an architecture's
/// kernel-mode return arm: decide through
/// [`crate::preempt::irqentry_exit_preempts`], then preempt.
/// # SAFETY: same contract as [`preempt_schedule_irq`].
/// # C: O(1) plus the switch
pub unsafe fn irqentry_exit_cond_resched<G: IrqGate>(kind: crate::preempt::EntryKind,
    regs_irqs_off: bool) {
    if !runqueue_active() { return; }
    if !crate::preempt::irqentry_exit_preempts(kind, regs_irqs_off,
        crate::preempt::preempt_count(), current_is_idle(), crate::preempt::need_resched()) {
        return;
    }
    // SAFETY: forwarded IRQ-return contract.
    unsafe { preempt_schedule_irq::<G>(); }
}

/// Linux `preempt_schedule_irq`: take a pending reschedule from a kernel-mode
/// IRQ return after hardirq/softirq accounting has dropped. Exactly Linux's
/// loop: `preempt_disable(); local_irq_enable(); __schedule(SM_PREEMPT);
/// local_irq_disable();`. The credit is raised BEFORE interrupts open, so a
/// nested interrupt's own return sees a non-zero count and cannot stack a
/// second scheduler frame on this task's stack; the incoming task's
/// `finish_task_switch` pays the credit back.
///
/// # SAFETY: caller is the outer IRQ-return path on the interrupted task's
/// stack, with IRQs masked, no hardirq/softirq nesting, and no rq lock held.
/// # C: O(log N) per actual switch
pub unsafe fn preempt_schedule_irq<G: IrqGate>() {
    // An IRQ can be used during architectural bring-up before this CPU has
    // installed its idle task.  Linux brings its boot idle task online before
    // enabling scheduler-driving interrupts; do not let a diagnostic or
    // firmware IRQ turn that pre-scheduler state into a context switch.
    if !irq_return_may_schedule(runqueue_active(), crate::preempt::should_resched) { return; }
    debug_assert_eq!(crate::preempt::preempt_count(), 0,
        "IRQ-return schedule with nonzero preempt count");
    debug_assert!(crate::preempt::irqs_disabled(),
        "IRQ-return schedule entered with IRQs enabled");
    loop {
        if switch_pending() { return; }
        super::provenance::schedule_entry();
        crate::preempt::preempt_disable();
        // SAFETY: the scheduler credit is held across the enabled window;
        // the round keeps its internal IRQ-save disabled so the outer restore
        // below closes the return path.
        let flags = unsafe { G::save_enable() };
        // SAFETY: IRQ-return safe point with the scheduler credit held.
        unsafe { schedule_round(true, SchedMode::Preempt); }
        // SAFETY: `flags` came from this iteration's matching save_enable.
        unsafe { G::restore(flags); }
        if !crate::preempt::should_resched() { break; }
    }
}

/// True iff the global runqueue is installed.
/// # C: O(1)
pub fn runqueue_active() -> bool { global().is_some() }

/// Admit IRQ-return scheduling only after this CPU has an idle/current task.
/// # C: O(1)
#[inline]
fn irq_return_may_schedule(runqueue: bool, requested: impl FnOnce() -> bool) -> bool {
    runqueue && requested()
}

#[cfg(test)]
mod tests {
    use core::cell::Cell;

    #[test]
    fn irq_return_never_schedules_before_the_idle_task_exists() {
        // The runqueue-owning idle task is the scheduler's first `current`.
        // A pre-init timer may request rescheduling, but cannot consume it.
        let queried = Cell::new(false);
        assert!(!super::irq_return_may_schedule(false, || {
            queried.set(true);
            true
        }));
        assert!(!queried.get(), "pre-init must not read pre-task reschedule state");
        assert!(!super::irq_return_may_schedule(true, || false));
        assert!(super::irq_return_may_schedule(true, || true));
    }
}

/// Borrow `current` task. Returns `None` if no runqueue is up
/// (boot phase before `install_default_runqueue`).
/// # C: O(1)
pub fn current() -> Option<&'static Task> {
    #[cfg(all(target_os = "oxide-kernel", target_arch = "x86_64"))]
    {
        // SAFETY: the local runqueue publishes its owned Task in the CPU page and
        // clears it before teardown. This task resumes on its own kernel stack.
        let task = unsafe { hal_x86_64::linux_current_task().cast::<Task>().as_ref() }?;
        task.debug_check_canary("current_ref");
        Some(task)
    }
    #[cfg(all(target_os = "oxide-kernel", target_arch = "aarch64"))]
    {
        // CPU selection and its runqueue's current pointer form one snapshot.
        // Once identified, the executing task stays alive through migration.
        // SAFETY: no scheduling or sleeping in the local runqueue lookup;
        // restore the caller's IRQ state even when no runqueue is installed.
        unsafe {
            let flags = hal_aarch64::ArmIrqGate::save_disable();
            core::sync::atomic::compiler_fence(Ordering::SeqCst);
            let task = global().map(|rq| rq.current_ref());
            core::sync::atomic::compiler_fence(Ordering::SeqCst);
            hal_aarch64::ArmIrqGate::restore(flags);
            task
        }
    }
    #[cfg(not(target_os = "oxide-kernel"))]
    {
        let rq = global()?;
        // SAFETY: the installed local runqueue owns the currently executing task.
        Some(unsafe { rq.current_ref() })
    }
}

/// Clone the scheduler-owned reference to the task running on this CPU.
/// Task constructors use this to publish ownership links without searching
/// the global task registry. IRQ exclusion keeps CPU selection and the
/// runqueue's current pointer in one snapshot.
/// # C: O(1)
pub fn current_arc() -> Option<Arc<Task>> {
    use crate::live::runqueue::RqIrq;
    // SAFETY: IRQ exclusion prevents a local schedule from replacing the
    // runqueue-owned current reference until its strong count is incremented.
    unsafe {
        let flags = RqIrq::save_disable();
        core::sync::atomic::compiler_fence(Ordering::SeqCst);
        let task = global().map(|rq| rq.current_arc());
        core::sync::atomic::compiler_fence(Ordering::SeqCst);
        RqIrq::restore(flags);
        task
    }
}

/// Current task's mount-namespace id (0 if no current task).
/// # C: O(1)
pub fn current_mount_ns() -> u64 {
    current().and_then(Task::mount_namespace_id).unwrap_or(0)
}

/// Current task's chroot root path, or None when it is "/" or no current.
/// # C: O(1) + clone
pub fn current_chroot_root() -> Option<String> {
    let c = current()?;
    let r = c.fs_context_snapshot()?.root();
    if r == "/" { None } else { Some(r) }
}

/// Retire the running task: notify, then publish Zombie state.
///
/// Linux `do_exit`'s tail — `exit_notify(tsk, group_dead)` and then
/// `do_task_dead()`. Both happen on the dying task's OWN stack, before its
/// final schedule, and both of this kernel's retirement sites (`sys_exit` and
/// fatal-signal termination) already run there.
///
/// The notification used to run on the context-switch tail instead, which put
/// it — and the whole task teardown its registry snapshot can open — on the
/// stack of every path in the kernel that can block: 3.3 KiB of a 13 KiB
/// aarch64 budget, charged to callers with nothing to do with task exit. The
/// hazard that forced it there is gone: the kernel stack is now released by the
/// switch tail rather than by the reaper (`Task::release_kernel_stack`), so a
/// parent that reaps the instant the zombie is published cannot free a stack
/// this task is still running on. The task itself stays alive across the
/// notification because the runqueue holds a reference to the running task,
/// exactly as `rq->curr` does.
///
/// Release root and pwd before notifying waiters or publishing terminal state.
///
/// # C: O(threads in group) + notification and final-owner teardown
/// # Ctx: sleepable process or kthread context, IRQs enabled, no caller locks
/// # Sleeps: yes, final root or pwd dput may evict an inode
pub fn mark_done(task: &Task) {
    task.exit_fs();
    exit_notify(task);
    task.mark_done();
}

/// Linux `exit_notify`: publish the group exit so `wait4` can see it, and hand
/// the orphaned process group its POSIX hangup.
///
/// Takes its own reference through the task registry rather than reconstructing
/// one from a raw pointer: this kernel has already paid once for hand-rolled
/// `Arc` refcount machinery in the scheduler, and the registry is how every
/// other subsystem obtains a task reference. A task with no registry entry has
/// nothing to notify — it was never published.
/// # C: O(threads in group)
fn exit_notify(task: &Task) {
    let Some(task) = crate::registry::lookup(task.tid) else { return };
    let group = alloc::sync::Arc::clone(&task.thread_group);
    let disposition = group.finish_exit(alloc::sync::Arc::clone(&task));
    if !matches!(disposition, crate::thread_group::ExitDisposition::AlreadyRetired)
        && !task.pid.is_group_leader() && task.traced_by.load(Ordering::Acquire) != 0
    {
        super::super::zombies::enqueue_zombie(task);
    }
    match disposition {
        crate::thread_group::ExitDisposition::WaitableLeader(leader) => {
            // Group-dead: the process leaves its desktop before its parent
            // can reap it.
            super::super::run_desktop_detach(&group);
            super::super::zombies::enqueue_zombie(leader);
        }
        crate::thread_group::ExitDisposition::AlreadyRetired
        | crate::thread_group::ExitDisposition::ReleasedThread
        | crate::thread_group::ExitDisposition::DeferredLeader => {}
    }
}

/// Tear down the global runqueue and return run stats. Used by
/// smoke harnesses that install a transient runqueue.
/// # SAFETY: caller is the boot path post-run; no kthread is
/// current; IRQs masked.
/// # C: O(N_tasks) drop
pub unsafe fn uninstall_global_with_stats() -> Option<RunStats> {
    // SAFETY: caller is boot path post-run; no kthread is current; IRQs masked; uninstall_global delegates the same invariants.
    let _ = unsafe { uninstall_global() }?;
    let stats = RunStats {
        yields_total:       VOLUNTARY.swap(0, Ordering::AcqRel),
        voluntary_switches: 0,
        irq_switches:       0,
    };
    let mut s = stats;
    s.voluntary_switches = s.yields_total;
    Some(s)
}
