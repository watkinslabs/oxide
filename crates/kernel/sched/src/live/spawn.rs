// `spawn_kernel_thread` — real kthread spawn per `13§4`.
//
// Allocates a kernel stack, builds the per-arch HAL `Context`
// scaffold via `Context::new_kernel_with_irq_frame` (so the kthread
// can be entered via the IRQ-tail epilogue per `14§5.6`/`14§6.5`), wraps the
// task in `Arc<Task>`, and enqueues it on the global runqueue's
// CFS class. Idle tasks are constructed by `install_default_runqueue`
// in `schedule.rs`; this path is for runnable kthreads only.
//
// Stack discipline (`13§5` + `14§5`):
//   - 16 KiB default per kthread (matches the prior ksched.rs shim).
//   - Stack is a `Box<[u8]>` owned by the `Task`; freed when the
//     last `Arc<Task>` strong ref drops.
//   - `kernel_stack` AtomicPtr stores the top-of-stack (one past
//     the last byte) for `set_rsp0` / per-arch entry use.
//
// Class assignment v1: every kthread is `SchedClass::Normal { weight=1024 }`
// (Linux nice=0). RT spawn is a follow-up that wires `13§3` priorities.

use alloc::sync::Arc;
use core::sync::atomic::Ordering;

use hal::{Context, TimerOps};
use crate::{SchedClass, Task};
use crate::task::dup;
use vmm::AddressSpace;

pub(super) mod inherit;

#[inline]
fn monotonic_ns() -> u64 {
    #[cfg(target_arch = "x86_64")]
    { hal_x86_64::X86TimerOps::monotonic_ns().0 }
    #[cfg(target_arch = "aarch64")]
    { hal_aarch64::ArmTimerOps::monotonic_ns().0 }
}

#[cfg(target_arch = "x86_64")]
type ArchCtx = hal_x86_64::ContextX86_64;
#[cfg(target_arch = "aarch64")]
type ArchCtx = hal_aarch64::ContextAArch64;

/// Per-arch shim invoking `<ArchCtx>::new_user_with_irq_frame`.
/// Both impls are inherent (not on the `hal::Context` trait) so
/// dispatch goes through this thin shim.
#[cfg(target_arch = "x86_64")]
fn build_user_arch_ctx(stack_top: *mut u8, user_ip: u64, user_sp: u64) -> ArchCtx {
    ArchCtx::new_user_with_irq_frame(stack_top, user_ip, user_sp)
}
#[cfg(target_arch = "aarch64")]
fn build_user_arch_ctx(stack_top: *mut u8, user_ip: u64, user_sp: u64) -> ArchCtx {
    ArchCtx::new_user_with_irq_frame(stack_top, user_ip, user_sp)
}
#[cfg(target_arch = "x86_64")]
fn build_user_arch_ctx_with_arg(stack_top: *mut u8, user_ip: u64, user_sp: u64, arg0: u64) -> ArchCtx {
    ArchCtx::new_user_with_irq_frame_and_arg(stack_top, user_ip, user_sp, arg0)
}
#[cfg(target_arch = "aarch64")]
fn build_user_arch_ctx_with_arg(stack_top: *mut u8, user_ip: u64, user_sp: u64, arg0: u64) -> ArchCtx {
    ArchCtx::new_user_with_irq_frame_and_arg(stack_top, user_ip, user_sp, arg0)
}

/// Default kthread stack size. Mirrors the prior ksched.rs shim;
/// `13§5` doesn't pin a number — Linux uses 16 KiB on x86_64 too.
pub const KTHREAD_STACK_BYTES: usize = 16 * 1024;

/// Linux nice=0 weight per the CFS prio→weight table. v1 every
/// spawned kthread runs at nice=0 until `sched_setscheduler` lands.
pub const DEFAULT_WEIGHT: u32 = 1024;

/// Monotonic TID source per `01§1`. Tids 1..0xFFF reserved for
/// init / user-space identifiers populated externally; the
/// kernel-side spawn paths hand out from 0x1000 upward. Wraps to
/// 0x1000 on overflow (well past v1's expected task count).
static NEXT_TID: core::sync::atomic::AtomicU32
    = core::sync::atomic::AtomicU32::new(0x1000);

/// Allocate a fresh kernel-side TID. Strictly monotonic for v1.
/// # C: O(1)
pub fn next_tid() -> u32 {
    let t = NEXT_TID.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    if t < 0x1000 {
        // Wrapped — exceedingly unlikely v1 but recover gracefully.
        NEXT_TID.store(0x1000, core::sync::atomic::Ordering::Relaxed);
        0x1000
    } else {
        t
    }
}

/// Errors `spawn_kernel_thread` can return.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum SpawnError {
    /// No global runqueue installed — boot path didn't run
    /// `install_default_runqueue` yet.
    NoRunqueue,
    /// The concrete kernel-stack memcg charge was rejected.
    NoMem,
    /// The forking task holds a `SCHED_DEADLINE` reservation and did not ask
    /// for `SCHED_RESET_ON_FORK`. Surfaces as `EAGAIN`: the child cannot
    /// inherit an admitted reservation, and silently demoting it would give a
    /// real-time program a fair-class child it never asked for.
    Again,
}

/// Spawn a runnable kernel thread under the global runqueue.
///
/// Returns the `Arc<Task>` so the caller (typically a smoke
/// driver) can read tid / poll done. The task is enqueued in the
/// CFS class with `vruntime=0` (will be lifted to `min_vruntime`
/// on first pick if the RQ already advanced).
///
/// # SAFETY: caller is the boot path or a kthread on the same CPU
/// the runqueue serves; allocator + per-arch HAL state up; the
/// runqueue installed via `install_default_runqueue`. The returned
/// task's stack memory is owned by the `Arc` — callers must not
/// drop the last strong ref while the task is still running.
/// # C: O(stack_size) zero-fill + O(log N) CFS insert
/// # Ctx: pre-init, IRQ-off, single-CPU
pub unsafe fn spawn_kernel_thread(
    tid: u32,
    name: &'static str,
    entry: extern "C" fn(usize) -> !,
    arg: usize,
) -> Result<Arc<Task>, SpawnError> {
    if super::runqueue::global().is_none() { return Err(SpawnError::NoRunqueue); }

    // 1. Build the Task carrier (no stack, default vruntime) inside its Arc.
    let class = SchedClass::Normal { weight: DEFAULT_WEIGHT };
    let mut arc = dup::new_kthread_arc(tid, name, class);
    let task = dup::unique_mut(&mut arc);

    // 2. Allocate + install the guard-paged kernel stack (CONFIG_VMAP_STACK).
    // SAFETY: `task` is unpublished; no concurrent reader of kernel_stack exists yet.
    if !unsafe { task.install_stack() } { return Err(SpawnError::NoMem); }
    if !task.try_charge_kernel_stack(cgroup::kernel_context_memcg()) {
        return Err(SpawnError::NoMem);
    }
    let stack_top = task.kernel_stack.load(Ordering::Acquire);

    // 3. Build the per-arch HAL Context onto the stack scaffold.
    // SAFETY: stack_top is the freshly-installed top-of-stack, 16-byte aligned per Box's u8 alignment + KTHREAD_STACK_BYTES being a 16-multiple; entry is a valid extern "C" fn(usize)->!; the new_kernel_with_irq_frame layout reserves the bytes it writes below stack_top per `14§5.6`/`14§6.5`. arch_ctx_ptr<ArchCtx>() asserts size fits.
    unsafe {
        let p = task.arch_ctx_ptr::<ArchCtx>();
        core::ptr::write(p, ArchCtx::new_kernel_with_irq_frame(stack_top, entry, arg));
    }

    // 4. Publish through the same active-aware placement owner as fork/wake.
    let start_boottime_ns = monotonic_ns();
    task.start_boottime_ns = start_boottime_ns;
    arc.spawn_ns.store(start_boottime_ns, Ordering::Release);
    super::registry::insert(&arc);
    wake_new_task(&arc);
    // Per `13§9` wake→resched: a freshly-runnable task may
    // outrank the current; flag a reschedule so the next
    // preempt-enable / syscall-return point picks it up.
    crate::preempt::set_need_resched();
    Ok(arc)
}

/// Spawn a user-mode task. Allocates a 16 KiB kernel stack,
/// builds the per-arch HAL `Context` scaffold via the user-mode
/// flavor of `new_*_with_irq_frame`, attaches `mm`, wraps in
/// `Arc<Task>`, and enqueues on the runqueue's CFS class. When
/// `schedule()` later picks this task, the asm IRQ epilogue
/// iretq/eret's into ring 3 / EL0 at `entry_va` with the stack
/// pointer at `user_sp`.
///
/// Both arches now supported. arm sp_el0 save/restore lives in
/// the IRQ frame asm + `Context::new_user_with_irq_frame` (P2-13e).
///
/// # SAFETY: caller is the boot path or kernel context on the
/// same CPU as the runqueue; user_as has been activated so the
/// new task's mm matches the live CR3 / TTBR0; PMM + per-arch
/// HAL up. The task's stack memory is owned by the returned
/// `Arc<Task>`.
/// # C: O(stack_size) zero-fill + O(log N) CFS insert
/// # Ctx: pre-init or kernel ctx; preempt-off
pub unsafe fn spawn_user_thread(
    tid: u32,
    name: &'static str,
    entry_va: u64,
    user_sp: u64,
    mm: Arc<AddressSpace>,
) -> Result<Arc<Task>, SpawnError> {
    // SAFETY: caller upholds spawn_user_thread_with_vpid's preconditions; vpid=0 means "use real tgid/tid" (no namespace remapping).
    unsafe { spawn_user_thread_with_vpid(tid, 0, 0, name, entry_va, user_sp, mm) }
}

/// Same as `spawn_user_thread` but stamps `vtgid` / `vtid` into the
/// new `Task` BEFORE registry insert + runqueue enqueue. Used by the
/// PID 1 spawn path: musl crt1 calls `set_tid_address` very early
/// and caches the return as `__libc.tid`, so the pid-namespace
/// virtualization MUST be in place by the time the task makes its
/// first syscall — race-free guarantees require setting it on the
/// `Task` before any other CPU / preemption point can observe it.
///
/// `vpid_tgid == 0` and `vpid_tid == 0` mean "no namespace
/// remapping" (Task::new_user defaults).
///
/// # SAFETY: same preconditions as `spawn_user_thread`.
/// # C: O(stack_size) zero-fill + O(log N) CFS insert
/// # Ctx: pre-init or kernel ctx; preempt-off
pub unsafe fn spawn_user_thread_with_vpid(
    tid: u32,
    vpid_tgid: u32,
    vpid_tid: u32,
    name: &'static str,
    entry_va: u64,
    user_sp: u64,
    mm: Arc<AddressSpace>,
) -> Result<Arc<Task>, SpawnError> {
    if super::runqueue::global().is_none() { return Err(SpawnError::NoRunqueue); }

    let class = SchedClass::Normal { weight: DEFAULT_WEIGHT };
    let mut arc = dup::new_user_arc(tid, name, class, mm);
    let task = dup::unique_mut(&mut arc);

    // F153-1: stamp namespace-visible pids on the Task before
    // it's made visible via registry/runqueue.
    if vpid_tgid != 0 { task.security.vtgid.store(vpid_tgid, Ordering::Release); }
    if vpid_tid  != 0 { task.security.vtid.store(vpid_tid,   Ordering::Release); }
    // The fresh thread group's pgrp/session both reference this task's PID
    // identity. Publishing mappings on that identity supplies every visible
    // number; there is no numeric shadow to re-seed.

    // SAFETY: task is local; no concurrent reader. install_stack allocates a
    // guard-paged kernel stack (Linux CONFIG_VMAP_STACK) and stores its top.
    if !unsafe { task.install_stack() } { return Err(SpawnError::NoMem); }
    let stack_memcg = crate::current()
        .map(|task| cgroup::cgroup_of(task.tid as u64))
        .unwrap_or_else(cgroup::kernel_context_memcg);
    if !task.try_charge_kernel_stack(stack_memcg) {
        return Err(SpawnError::NoMem);
    }
    let stack_top = task.kernel_stack.load(Ordering::Acquire);

    // SAFETY: stack_top is freshly-installed top-of-stack; entry_va + user_sp are caller-validated user addresses; the synthetic IRQ frame uses USER selectors / EL0 SPSR so the shared epilogue's iretq/eret lands at CPL=3 / EL0.
    unsafe {
        let p = task.arch_ctx_ptr::<ArchCtx>();
        core::ptr::write(p, build_user_arch_ctx(stack_top, entry_va, user_sp));
    }

    let start_boottime_ns = monotonic_ns();
    task.start_boottime_ns = start_boottime_ns;
    arc.spawn_ns.store(start_boottime_ns, Ordering::Release);
    super::registry::insert(&arc);
    wake_new_task(&arc);
    // Per `13§9` wake→resched: same rule for user-thread spawn.
    crate::preempt::set_need_resched();
    Ok(arc)
}

/// Build a user task that is NOT yet visible: no registry entry, no runqueue
/// entry, and no entry point armed. The caller finishes construction — the
/// descriptor table, the credential set, the fs context, the program image —
/// then calls [`arm_user_entry`], [`publish_new_task`] and [`wake_new_task`] in
/// that order.
///
/// The kernel -> userspace helper path needs this shape: it runs on a worker
/// thread with interrupts enabled, so a task made runnable before its
/// descriptor table exists could reach user mode and fail its first write. The
/// boot spawn avoids that window by keeping interrupts masked, which a worker
/// cannot do across an address-space load.
///
/// # SAFETY: kernel context with the allocator and per-arch HAL up. The caller
/// owns the returned task until it publishes it, and must not let any other
/// CPU observe it before then.
/// # C: O(stack_size) zero-fill
/// # Ctx: process
pub unsafe fn new_user_task_unpublished(
    tid: u32,
    vpid_tgid: u32,
    vpid_tid: u32,
    name: &'static str,
    mm: Arc<AddressSpace>,
) -> Result<Arc<Task>, SpawnError> {
    if super::runqueue::global().is_none() { return Err(SpawnError::NoRunqueue); }
    let class = SchedClass::Normal { weight: DEFAULT_WEIGHT };
    let mut arc = dup::new_user_arc(tid, name, class, mm);
    let task = dup::unique_mut(&mut arc);
    if vpid_tgid != 0 {
        task.security.vtgid.store(vpid_tgid, Ordering::Release);
    }
    if vpid_tid != 0 { task.security.vtid.store(vpid_tid, Ordering::Release); }
    // SAFETY: `task` is unpublished; no concurrent reader of kernel_stack exists yet.
    if !unsafe { task.install_stack() } { return Err(SpawnError::NoMem); }
    if !task.try_charge_kernel_stack(cgroup::kernel_context_memcg()) {
        return Err(SpawnError::NoMem);
    }
    let start_boottime_ns = monotonic_ns();
    task.start_boottime_ns = start_boottime_ns;
    arc.spawn_ns.store(start_boottime_ns, Ordering::Release);
    Ok(arc)
}

/// Arm an unpublished user task's entry point and stack pointer, writing the
/// synthetic frame the scheduler's return epilogue drops into user mode
/// through. Separate from construction so the image can be loaded — and the
/// entry point therefore known — after the task exists.
///
/// # SAFETY: `task` must be unpublished (no registry entry, no runqueue entry,
/// never scheduled), so this is the sole writer of its arch context;
/// `entry_va` and `user_sp` must lie in that task's own address space.
/// # C: O(1)
pub unsafe fn arm_user_entry(task: &Task, entry_va: u64, user_sp: u64) {
    // SAFETY: forwards to the argument-carrying form with no argument; the
    // task is the same unpublished task this function documents.
    unsafe { arm_user_entry_with_argument(task, entry_va, user_sp, 0) }
}

/// Arm a user entry that receives one argument in the first argument
/// register. The runtime loader handover enters an initialization thunk that
/// reads its startup context from there, so an entry armed without it would
/// hand the thunk a null pointer.
/// # C: O(1)
/// # Ctx: task unpublished
pub unsafe fn arm_user_entry_with_argument(task: &Task, entry_va: u64, user_sp: u64, argument: u64) {
    let stack_top = task.kernel_stack.load(Ordering::Acquire);
    // SAFETY: stack_top is the task's installed top-of-stack; the task is unpublished so nothing can be mid-switch on it; the synthetic frame uses USER selectors / EL0 SPSR so the shared epilogue lands at CPL=3 / EL0.
    unsafe {
        let p = task.arch_ctx_ptr::<ArchCtx>();
        core::ptr::write(p, build_user_arch_ctx_with_arg(stack_top, entry_va, user_sp, argument));
    }
}



/// Fork-specific user-task spawn (P5-10): identical to
/// `spawn_user_thread` but builds the arch ctx via the
/// fork-aware constructor that copies the parent's saved
/// syscall-frame regs into the child's iretq scratch slots and
/// the Context callee-saved fields. Child's `rax` is forced to 0
/// so the post-syscall return value is `fork() == 0`.
///
/// `entry_va` / `user_sp` come from `current_pt_regs()` (the
/// parent's RIP just past the syscall + the parent's user RSP at
/// syscall time). `regs` is captured from
/// the same frame BEFORE this call so the parent's
/// state is still intact on the saved stack.
///
/// # SAFETY: same preconditions as `spawn_user_thread`; in
/// addition `regs` must reflect the parent's saved-syscall state
/// (i.e., captured during dispatch on the parent's per-task
/// kernel stack).
/// # C: O(1)
#[cfg(target_arch = "x86_64")]
pub unsafe fn spawn_user_thread_for_fork(
    tid: u32,
    name: &'static str,
    entry_va: u64,
    user_sp: u64,
    user_rflags: u64,
    regs: &hal_x86_64::ForkRegs,
    mm: Arc<AddressSpace>,
    thread_group: Option<Arc<crate::thread_group::ThreadGroup>>,
) -> Result<Arc<Task>, SpawnError> {
    let _rq = match super::runqueue::global() {
        Some(r) => r,
        None    => return Err(SpawnError::NoRunqueue),
    };

    let class = SchedClass::Normal { weight: DEFAULT_WEIGHT };
    let mut arc = dup::new_user_arc(tid, name, class, mm);
    let task = dup::unique_mut(&mut arc);
    if let Some(group) = thread_group {
        task.join_thread_group(group);
    }

    // Inherit credentials from the running parent. Parent is current()
    // since fork is a synchronous syscall on the parent's CPU. If
    // current() is None (boot path) the default Creds::root() stands.
    // Fork/clone state the child inherits from its parent — one owner for
    // both arches (`spawn/inherit.rs`), so an addition cannot land on x86_64
    // and be forgotten on aarch64 the way `ioprio` and `exe_path` were.
    if let Some(p) = super::current() {
        if super::sched_fork::dl_fork_refused(p) { return Err(SpawnError::Again); }
    }
    inherit::inherit_from_parent(task);

    // SAFETY: task is unpublished; no concurrent reader. install_stack allocates
    // a guard-paged kernel stack (Linux CONFIG_VMAP_STACK) and stores its top.
    if !unsafe { task.install_stack() } { return Err(SpawnError::NoMem); }
    let stack_top = task.kernel_stack.load(Ordering::Acquire);

    // F156 + B38: inherit parent's fs_base so CLONE_VM children see the
    // same TLS that musl/glibc set up via arch_prctl(ARCH_SET_FS).
    // Without this, all %fs:offs reads in the child go to
    // (fs_base=0)+offs and hit unmapped/wrong memory — getty's
    // argv-from-TLS path ends up reading code-segment bytes as paths.
    //
    // B38 fix: read the LIVE IA32_FS_BASE MSR rather than the saved
    // `arch_ctx.fs_base` field. arch_prctl(ARCH_SET_FS) writes the MSR
    // directly and only the next context switch syncs it back to
    // arch_ctx; a fork() that lands between the two would otherwise
    // pull a stale (often zero) value into the child. Mirrors the
    // aarch64 fork path which already reads live TPIDR_EL0 via mrs.
    // SAFETY: rdmsr IA32_FS_BASE at CPL=0 is unconditionally legal; we
    // are on the parent's syscall stack so the MSR holds the parent's
    // user FS_BASE.
    let parent_fs_base = unsafe { hal_x86_64::get_user_fs_base() };
    // Same argument for the user GS base (`arch_prctl(ARCH_SET_GS)`), which
    // kernel mode keeps in IA32_KERNEL_GS_BASE. Reading the live MSR rather
    // than the saved `arch_ctx.gs_base` closes the same window: a fork that
    // lands between an ARCH_SET_GS and the next context switch would
    // otherwise hand the child a stale base.
    // SAFETY: rdmsr IA32_KERNEL_GS_BASE at CPL=0 is unconditionally legal; we
    // are on the parent's syscall stack so the MSR holds the parent's user GS base.
    let parent_gs_base = unsafe { hal_x86_64::get_user_gs_base() };
    // SAFETY: stack_top freshly installed; entry_va/user_sp/regs from parent's saved frame; new_user_for_fork lays out the iretq frame for ring-3 resume with regs preloaded.
    unsafe {
        let p = task.arch_ctx_ptr::<ArchCtx>();
        core::ptr::write(p, ArchCtx::new_user_for_fork(stack_top, entry_va, user_sp, user_rflags, regs, parent_fs_base, parent_gs_base));
    }

    let start_boottime_ns = monotonic_ns();
    task.start_boottime_ns = start_boottime_ns;
    arc.spawn_ns.store(start_boottime_ns, Ordering::Release);
    // The caller publishes only after every fallible clone step completes.
    Ok(arc)
}

/// Publish a fully initialized clone in the task/PID registry. A thread
/// that joined an existing group becomes one of its live members here, on
/// every creation path (Linux `copy_process` raises `signal->live` for each
/// `CLONE_THREAD` child): an uncounted thread's exit would end the group and
/// close every handle the still-running process holds. # C: O(N_tasks)
pub fn publish_new_task(task: &Arc<Task>) {
    if !task.pid.is_group_leader() { task.thread_group.commit_member(); }
    crate::cgroup::commit_untracked_nt_task(task);
    crate::cgroup::with_group_writer(|| {
        crate::cgroup::sync_task_group(task);
        super::registry::insert(task);
    });
}

/// Linux `wake_up_new_task`: make a freshly-built task (registered but not yet
/// runnable) schedulable. Call ONLY after every field a running child could
/// observe — FS_BASE/TLS, vtgid, fd table, sigmask, `set_child_tid` — is final,
/// so no CPU picks a half-constructed task. # C: O(1)
pub fn wake_new_task(task: &Arc<Task>) {
    if task.nt_suspend_requested() { return; }
    // Linux `wake_up_new_task` picks the CPU with
    // `__set_task_cpu(p, select_task_rq(p, task_cpu(p), WF_FORK))` BEFORE
    // `activate_task`. Enqueueing unconditionally on the forking CPU instead
    // makes the mask a clone inherited from its parent (`CPUAffinity=`,
    // `taskset`, `cpuset.cpus`) a no-op until some later balance pass happens
    // to move it — i.e. the mask is stored but not honoured at birth.
    // SAFETY: publication site — the caller owns an Arc, the task is fully
    // initialized and registered, Runnable, and on no runqueue yet.
    unsafe { super::ttwu::place_runnable(Arc::clone(task), false); }
}

/// aarch64 mirror of `spawn_user_thread_for_fork`. The arm path
/// has no separate user_rflags arg (SPSR_EL1 is encoded inside
/// `ForkRegs.spsr_el1`); `entry_va` is the parent's saved ELR_EL1
/// (the post-SVC PC) and `user_sp` is either parent's SP_EL0 or
/// the clone(2)-supplied child stack.
/// # SAFETY: same preconditions as `spawn_user_thread`; in addition
/// `regs` must reflect the parent's saved-syscall state captured
/// during dispatch on the parent's per-task kernel stack.
/// # C: O(1)
#[cfg(target_arch = "aarch64")]
pub unsafe fn spawn_user_thread_for_fork(
    tid: u32,
    name: &'static str,
    entry_va: u64,
    user_sp: u64,
    regs: &hal_aarch64::ForkRegs,
    mm: Arc<AddressSpace>,
    thread_group: Option<Arc<crate::thread_group::ThreadGroup>>,
) -> Result<Arc<Task>, SpawnError> {
    let _rq = match super::runqueue::global() {
        Some(r) => r,
        None    => return Err(SpawnError::NoRunqueue),
    };

    let class = SchedClass::Normal { weight: DEFAULT_WEIGHT };
    let mut arc = dup::new_user_arc(tid, name, class, mm);
    let task = dup::unique_mut(&mut arc);
    if let Some(group) = thread_group {
        task.join_thread_group(group);
    }

    // Fork/clone state the child inherits from its parent — one owner for
    // both arches (`spawn/inherit.rs`), so an addition cannot land on x86_64
    // and be forgotten on aarch64 the way `ioprio` and `exe_path` were.
    if let Some(p) = super::current() {
        if super::sched_fork::dl_fork_refused(p) { return Err(SpawnError::Again); }
    }
    inherit::inherit_from_parent(task);

    // SAFETY: task is unpublished; no concurrent reader. install_stack allocates
    // a guard-paged kernel stack (Linux CONFIG_VMAP_STACK) and stores its top.
    if !unsafe { task.install_stack() } { return Err(SpawnError::NoMem); }
    let stack_top = task.kernel_stack.load(Ordering::Acquire);

    // SAFETY: stack_top freshly installed; entry_va/user_sp/regs from parent's saved frame; new_user_for_fork lays out the IRQ-epilogue frame for EL0 resume with regs preloaded.
    unsafe {
        let p = task.arch_ctx_ptr::<ArchCtx>();
        core::ptr::write(p, ArchCtx::new_user_for_fork(stack_top, entry_va, user_sp, regs));
    }

    let start_boottime_ns = monotonic_ns();
    task.start_boottime_ns = start_boottime_ns;
    arc.spawn_ns.store(start_boottime_ns, Ordering::Release);
    // The caller publishes only after every fallible clone step completes.
    Ok(arc)
}
