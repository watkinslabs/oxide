// Return-to-user-mode work loop — the EXECUTOR half.
//
// Linux's `__exit_to_user_mode_loop`. One body, reached
// from EVERY return to user mode:
//
//   * syscall return  — `dispatch/core.rs` tail (Linux
//                       `syscall_exit_to_user_mode_prepare`)
//   * IRQ return      — `arch-irq` `oxide_irq_exit_to_user` on both arches
//                       (Linux `irqentry_exit` -> `irqentry_exit_to_user_mode`)
//   * exception return — the user-mode arm of each arch's fault vector
//
// Before B1471 only the syscall tail existed, so a task that never entered the
// kernel never reached a delivery point: a userspace spin loop took no
// SIGUSR1, ignored its own `alarm(2)` and survived SIGKILL.
//
// The DECISIONS (which work is pending, does the loop repeat, does a
// kernel-mode return run it at all) live ungated in `sched::exit_to_user` and
// are host-unit-tested there; this file is the gated mechanism.
//
// Module manifest:
//   `signal` — Linux `arch_do_signal_or_restart`: dequeue, deliver, and the
//              syscall-restart arm.

#![cfg(target_os = "oxide-kernel")]

pub mod signal;

use core::sync::atomic::Ordering;
use sched::exit_to_user::work;
use sync::IrqGate;

pub use crate::arch_frame::UserRegs;

#[cfg(target_arch = "x86_64")]
type ArchIrqGate = hal_x86_64::X86IrqGate;
#[cfg(target_arch = "aarch64")]
type ArchIrqGate = hal_aarch64::ArmIrqGate;

/// Linux `user_mode(regs)`: `!!(regs->cs & 3)` on x86_64,
/// `(regs->pstate & PSR_MODE_MASK) ==
/// PSR_MODE_EL0t` on arm64. The ONE place
/// either test is written — every return path asks this rather than
/// re-deriving `& 3` / `& 0xf` at the call site.
/// # SAFETY: `regs` is a live entry frame.
/// # C: O(1)
pub unsafe fn user_mode(regs: *const UserRegs) -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        use hal::uregs::x86_64::{X86_CS_RPL_MASK, X86_CS_RPL_USER};
        // SAFETY: caller's contract — `regs` is a live entry frame carrying a
        // CPU-pushed CS selector.
        let cs = unsafe { (*regs).cs };
        (cs & X86_CS_RPL_MASK) == X86_CS_RPL_USER
    }
    #[cfg(target_arch = "aarch64")]
    {
        use hal::uregs::aarch64::{PSR_MODE_EL0T, PSR_MODE_MASK};
        // SAFETY: same contract; `spsr_el1` is the saved PSTATE.
        let pstate = unsafe { (*regs).spsr_el1 };
        (pstate & PSR_MODE_MASK) == PSR_MODE_EL0T
    }
}

/// The interrupted context's syscall-return register — `rax` on x86_64, `x0`
/// on aarch64. Linux's `setup_sigframe` copies the WHOLE register set into the
/// signal frame and `handle_signal` overwrites that one slot only for the
/// syscall-restart arms; on an interrupt or exception return there is no
/// syscall, so the register holds ordinary user data and must be recorded
/// verbatim.
///
/// Getting this wrong is silent and severe: B1471's first arm64 differential
/// run delivered SIGUSR1 into a spin loop correctly, then `rt_sigreturn`
/// restored `x0 = 0` because the delivery had recorded a syscall return value
/// that did not exist — the resumed loop dereferenced its `stop` pointer,
/// which lived in x0, and took a NULL data abort.
/// # SAFETY: `regs` is a live entry frame.
/// # C: O(1)
unsafe fn frame_retval(regs: *const UserRegs) -> i64 {
    // SAFETY: caller's contract — `regs` is a live entry frame.
    #[cfg(target_arch = "x86_64")]
    { unsafe { (*regs).rax as i64 } }
    // SAFETY: same contract; `gp[0]` is the saved x0 slot.
    #[cfg(target_arch = "aarch64")]
    { unsafe { (*regs).gp[0] as i64 } }
}

/// Build the native x86-64 user APC trampoline on the target's user stack.
/// The callback is dequeued only after every user write and the saved frame
/// rewrite succeeds, so an invalid stack cannot consume queued work. `rax` is
/// the value the interrupted context resumes with: a syscall's return value,
/// which the frame's `rax` slot (the service number) does not hold.
#[cfg(target_arch = "x86_64")]
unsafe fn deliver_nt_apc(regs: *mut UserRegs, rax: u64) -> bool {
    let Some(task) = sched::live::current() else { return false; };
    if !task.is_nt_personality() { return false; }
    let Some(apc) = task.nt_apc_queue.peek_deliverable() else { return false; };
    // SAFETY: deliver_nt_apc's caller passes the live return-to-user frame this pass owns exclusively.
    let frame = unsafe { &mut *regs };
    if apc.routine == 0 || !uaccess::access_ok(apc.routine, 1) { return false; }
    let Some(continuation) = crate::nt_loader_proc::support_root(&task)
        .and_then(elf_load::pe_loader::nt_support::apc_continuation) else { return false; };
    let Some(callback_rsp) = crate::nt_apc_frame::callback_rsp(frame.rsp) else { return false; };
    if !uaccess::access_ok(callback_rsp, crate::nt_apc_frame::FRAME_BYTES as usize) { return false; }
    let image = crate::nt_apc_frame::image(continuation, [rax, frame.rbx, frame.rcx, frame.rdx, frame.rsi, frame.rdi,
        frame.r8, frame.r9, frame.r10, frame.r12, frame.r13, frame.r14, frame.r15, frame.rbp], frame.rip, frame.rsp);
    if uaccess::copy_to_user(callback_rsp, &image).is_err() { return false; }
    frame.rip = apc.routine;
    frame.rsp = callback_rsp;
    frame.rcx = apc.argument1;
    frame.rdx = apc.argument2;
    frame.r8 = apc.argument3;
    let _ = task.nt_apc_queue.pop();
    true
}

#[cfg(target_arch = "aarch64")]
unsafe fn deliver_nt_apc(_regs: *mut UserRegs, _rax: u64) -> bool { false }

/// Record the NT service `regs` returns from as interrupted for a restart
/// (`nt_service_frame::interrupt`).
/// # SAFETY: `regs` is the live return-to-user frame this pass owns.
#[cfg(target_arch = "x86_64")]
unsafe fn interrupt_nt_service(task: Option<&sched::Task>, regs: *mut UserRegs) {
    let Some(task) = task.filter(|task| task.is_nt_personality()) else { return; };
    // SAFETY: forwarded caller contract.
    unsafe { crate::nt_service_frame::interrupt(task, regs) }
}

#[cfg(target_arch = "aarch64")]
unsafe fn interrupt_nt_service(_task: Option<&sched::Task>, _regs: *mut UserRegs) {}

/// Apply a context set while the NT service `regs` returns from was
/// interrupted (`nt_service_frame::settle`).
/// # SAFETY: `regs` is the live return-to-user frame this pass owns.
#[cfg(target_arch = "x86_64")]
unsafe fn settle_nt_service(task: Option<&sched::Task>, regs: *mut UserRegs, restarting: bool) {
    let Some(task) = task.filter(|task| task.is_nt_personality()) else { return; };
    // SAFETY: forwarded caller contract.
    unsafe { crate::nt_service_frame::settle(task, regs, restarting) }
}

#[cfg(target_arch = "aarch64")]
unsafe fn settle_nt_service(_task: Option<&sched::Task>, _regs: *mut UserRegs, _restarting: bool) {}

/// Deliver one pending Windows exception into the user dispatcher. The frame
/// build lives in its own module; this loop only owns the decision to run it.
/// # SAFETY: `regs` is the live return-to-user frame of the current task.
// Keep the exception context off ordinary signal, IRQ, and fork-return stacks.
#[cfg(target_arch = "x86_64")]
#[inline(never)]
unsafe fn deliver_nt_exception(regs: *mut UserRegs) -> bool {
    // SAFETY: forwarding this pass's live entry frame to the one frame builder.
    unsafe { crate::nt_exception_frame::deliver(regs) }
}

#[cfg(target_arch = "aarch64")]
unsafe fn deliver_nt_exception(_regs: *mut UserRegs) -> bool { false }

/// Linux `__exit_to_user_mode_prepare()` and `exit_to_user_mode_loop()`.
///
/// `syscall_rv` is `Some` only on the syscall return path — Linux's
/// "did we come from a system call?" (`syscall_get_nr(regs) != -1` inside
/// `arch_do_signal_or_restart`). It gates the ERESTART* handling: an interrupt
/// return has no interrupted syscall to restart, and its return-value register
/// holds an ordinary user value that must not be rewritten.
///
/// Returns the value the syscall dispatcher should hand back; meaningless (and
/// ignored) when `syscall_rv` is `None`.
///
/// Interrupt discipline matches `__exit_to_user_mode_loop`: each pass runs its
/// work with interrupts ENABLED (delivery writes user memory and can fault;
/// `schedule()` must be able to take a tick), then masks them again before
/// re-reading the flags, so a signal posted after the last check is seen by
/// this loop rather than waiting for the next kernel entry.
///
/// # SAFETY: caller is a return-to-user path on the running task's own kernel
/// stack — never the per-CPU hardirq stack, and never with the hardirq
/// accounting still raised. `regs` is that path's live frame.
/// # C: O(1) per pass; passes bounded by `sched::exit_to_user::MAX_PASSES`
/// # Ctx: return-to-user
/// # Sleeps: yes — `schedule()` and a faulting frame write both can
#[inline(always)]
pub unsafe fn exit_to_user_mode_loop(regs: *mut UserRegs, syscall_rv: Option<i64>, from_irq: bool) -> u64 {
    let current = sched::live::current();
    let w = current.map(sched::exit_to_user::snapshot).unwrap_or(0);
    let restart = syscall_rv.is_some_and(syscall::restart::is_restart_code);

    // Linux's common return path is exactly one `read_thread_flags()` and one
    // unlikely branch. Do not enter the large executor merely to discover
    // that an ordinary syscall has no reschedule, signal, task work, freezer,
    // rseq event, or native-personality hook pending.
    if w & work::MASK == 0 && !restart {
        return finish_user_return(syscall_rv.unwrap_or(0), None);
    }

    // No interrupted syscall means the return-value register is ordinary user
    // state. Read it only on the slow path, when signal/native work may need to
    // preserve it in a user frame; IRQ and fork fast returns ignore the value.
    // SAFETY: caller's contract — `regs` is this return's live entry frame.
    let rv = match syscall_rv { Some(v) => v, None => unsafe { frame_retval(regs) } };
    // SAFETY: this wrapper forwards the caller's live-frame and return-context
    // guarantees to the cold executor unchanged.
    let (rv, arch_retval) = unsafe {
        exit_to_user_mode_loop_slow(regs, rv, syscall_rv.is_some(), from_irq, current, w)
    };
    finish_user_return(rv, arch_retval)
}

/// The out-of-line executor reached only when the canonical work word (or a
/// syscall restart sentinel) says work is owed.
/// # SAFETY: same contract as [`exit_to_user_mode_loop`].
#[inline(never)]
unsafe fn exit_to_user_mode_loop_slow(
    regs: *mut UserRegs,
    mut rv: i64,
    from_syscall: bool,
    from_irq: bool,
    mut current: Option<&'static sched::Task>,
    mut w: u32,
) -> (i64, Option<u64>) {
    // Linux enters `arch_do_signal_or_restart` on `_TIF_SIGPENDING`; a syscall
    // that returned an ERESTART* sentinel needs the same entry even when the
    // signal was consumed elsewhere (group-exit latch, a racing dequeue), which
    // is that function's `get_signal() == 0` arm. Without this the internal
    // -512/-514/-516 sentinel would reach userspace as a bogus errno.
    //
    // `rv` after `rt_sigreturn` is the return-value register restored out of a
    // user-written sigcontext, so a process can steer this test. Linux has the
    // identical exposure — `syscall_get_error(regs)` reads the same restored
    // `regs->ax` — and it is not an escalation: the restart arm only rewinds
    // the saved PC by the syscall instruction's length and reloads the syscall
    // number, and `rt_sigreturn` already lets the process choose its own PC
    // outright.
    let mut owe_signal_arm = from_syscall && syscall::restart::is_restart_code(rv);
    // An NT service leaving to be restarted is recorded before any work of
    // this return can read or set the thread's context.
    // SAFETY: this executor owns the live user frame until it returns.
    if owe_signal_arm { unsafe { interrupt_nt_service(current, regs) }; }
    // Set once a delivery rewrote the frame to re-enter a syscall, or seeded
    // the aarch64 handler's first argument: that word must reach the
    // dispatcher's return slot unmodified.
    let mut arch_retval: Option<u64> = None;
    // Only the FIRST pass after a syscall carries a restartable return value;
    // once a delivery has consumed it the frame holds an ordinary value.
    let mut syscall_pass = from_syscall;
    let mut passes: u32 = 0;
    loop {
        if w & work::MASK == 0 && !owe_signal_arm { break; }
        if let Some(task) = current {
            // SAFETY: this loop owns the actual live frame on every IRQ,
            // exception and syscall return; native restoration never uses a stale syscall frame.
            if let Some(status) = unsafe { crate::nt_native_thread::exit_to_user(task, regs) } {
                rv = status as i64;
                arch_retval = Some(status);
                owe_signal_arm = false;
                syscall_pass = false;
            }
        }
        // Only NT tasks deliver native callbacks. Keep the native termination
        // hook above independent and sample task state anew after every pass.
        let callbacks = current.filter(|t| t.is_nt_personality() && t.nt_native_thread.lock().callbacks_ready());
        let apc_pending = callbacks.is_some_and(|t| t.nt_apc_queue.delivery_pending());
        let exception_pending = callbacks.is_some_and(|t| t.nt_exception.is_pending());
        let nt_suspend_pending = callbacks.is_some_and(|t| !t.nt_creation_pending.load(Ordering::Acquire)
            && t.nt_suspend_requested());
        let want_notify = (w & work::NOTIFY_SIGNAL) != 0;
        let want_freeze = (w & work::FREEZE) != 0;
        let want_signal = (w & work::SIGPENDING) != 0 || owe_signal_arm || want_notify;
        let bounded = passes < sched::exit_to_user::MAX_PASSES;
        if !(sched::exit_to_user::should_continue(w, passes) || (want_signal && bounded)
            || (apc_pending && bounded) || (exception_pending && bounded)
            || (nt_suspend_pending && bounded)) { break; }
        passes += 1;
        // Linux `local_irq_enable()` at the top of the pass: delivery writes
        // user memory and can fault, and `schedule()` must be able to take a
        // tick. The matching mask is the `restore` at the bottom.
        // SAFETY: return-to-user context on the task's own kernel stack, with
        // no lock held and no hardirq field raised; paired 1:1 with `restore`.
        let flags = unsafe { ArchIrqGate::save_enable() };
        if (w & work::NEED_RESCHED) != 0
            && sched::preempt::preempt_count() == 0 && sched::preempt::take_need_resched() {
            if sched::rseq::try_grant_slice(from_irq, want_signal) {
                // An enabled user request consumed this reschedule.  The
                // extension expiry will request the next scheduling pass.
            } else {
            // SAFETY: return-to-user safe point — preempt_count is zero, we
            // are on the task's own kernel stack, and no hardirq field is
            // raised, so this is Linux's `schedule()` from the work loop.
            unsafe { sched::live::schedule(); }
            }
        }
        // Linux `get_signal()` clears TIF_NOTIFY_SIGNAL and runs task_work
        // before it dequeues an ordinary signal.
        if want_notify { if let Some(task) = current { sched::live::nt_suspend::run_system_work(task); } }
        if want_freeze {
            // SAFETY: this is the return-to-user safe point, after the entry
            // path released its locks and enabled interrupts.
            unsafe { sched::live::freezer::freeze_current_if_requested(); }
        }
        if nt_suspend_pending {
            // SAFETY: return-to-user context owns the live task frame and has
            // released all syscall locks before entering the scheduler.
            unsafe { sched::live::nt_suspend::suspend_current_if_requested(); }
        }
        if exception_pending || apc_pending {
            // A delivery records the frame it interrupts: a context set
            // while a now completed service was interrupted applies first.
            // SAFETY: this pass owns the live user frame.
            unsafe { settle_nt_service(current, regs, syscall_pass && syscall::restart::is_restart_code(rv)) };
        }
        if exception_pending {
            // SAFETY: the loop owns the live user frame and runs with the
            // current task's user address space active.
            let _ = unsafe { deliver_nt_exception(regs) };
        } else if apc_pending {
            // SAFETY: the loop owns the live user frame and runs with the
            // current task's user address space active.
            let _ = unsafe { deliver_nt_apc(regs, rv as u64) };
        }
        if want_signal {
            owe_signal_arm = false;
            // SAFETY: forwarded contract — `regs` is the live entry frame and
            // this pass exclusively owns it.
            let out = unsafe { signal::do_signal_or_restart(regs, rv, syscall_pass) };
            rv = out.rv;
            if out.arch_retval.is_some() { arch_retval = out.arch_retval; }
            syscall_pass = false;
        }
        // Linux `local_irq_disable()` before re-reading the flags: without it a
        // signal posted between the last check and the `iretq`/`eret` waits for
        // the next kernel entry, which for a spin loop is never.
        // SAFETY: restores the interrupt state this pass saved.
        unsafe { ArchIrqGate::restore(flags); }
        current = sched::live::current();
        w = current.map(sched::exit_to_user::refresh).unwrap_or(0);
    }
    if passes >= sched::exit_to_user::MAX_PASSES {
        klog::write_raw(b"[BUG] exit_to_user_mode_loop: work never cleared\n");
    }
    // Every restart decision is applied by now: a service that completed
    // returns to the context set while it was interrupted.
    // SAFETY: this executor owns the live user frame until it returns.
    unsafe { settle_nt_service(current, regs, false) };
    // Linux excludes `_TIF_RSEQ` from the repeat mask, then consumes the event
    // once after ordinary return work settles. Oxide's IRQ path performs the
    // actual PC fixup directly; this event publishes migrated CPU ids and must
    // never become a standing registration bit.
    if let Some(task) = current {
        if sched::exit_to_user::take(task, work::RSEQ) { crate::proc::rseq_writeback(); }
    }
    (rv, arch_retval)
}

/// Architecture return preparation shared by the fast and slow paths.
/// Keeping this separate leaves the common executor gate tiny while retaining
/// the mandatory LDT/I/O-bitmap convergence checks on every user return.
#[inline(always)]
fn finish_user_return(rv: i64, arch_retval: Option<u64>) -> u64 {
    // Linux's `install_ldt` IPIs every CPU in the mm's cpumask so a sibling
    // thread sees a new descriptor immediately. This port has no general
    // cross-CPU call — the only IPI vector is the TLB shootdown's single-slot
    // one — so convergence happens here instead: no thread re-enters user mode
    // with an LDTR older than its own address space. The gate is a relaxed
    // load of a global no system sets unless something called `modify_ldt`.
    if vmm::any_ldt_in_use() { reload_ldt_if_stale(); }
    // Linux `arch_exit_to_user_mode_prepare` publishes the incoming task's
    // I/O bitmap at the user-return boundary, after all kernel-only work.
    #[cfg(target_arch = "x86_64")]
    if let Some(current) = sched::live::current() {
        // Grant changes program the running CPU immediately, including final
        // revocation. Switching away from a grant parks the outgoing window.
        if current.security.tif_io_bitmap.load(Ordering::Acquire) {
            sched::ioport::arch::update(current);
        }
    }
    match arch_retval {
        Some(v) => v,
        None => syscall::restart::normalize_user_return(rv) as u64,
    }
}

/// Bring this CPU's LDTR up to date with the current task's address space.
/// Split out so the hot path is one relaxed load and a call that is never
/// taken on a system without an LDT.
/// # C: O(1)
#[inline(never)]
fn reload_ldt_if_stale() {
    let Some(cur) = sched::live::current() else { return };
    // SAFETY: the running task on this CPU; no concurrent mm writer per `13§5`.
    if let Some(mm) = unsafe { cur.mm_ref() } { sched::ldt::reload_current(mm); }
}

/// The registered `sched::exit_to_user::hook` body: Linux `irqentry_exit`.
/// Kernel-mode returns take the other arm and do nothing — an interrupt that
/// hit kernel code has no user register set to deliver into.
///
/// # SAFETY: invoked from an arch IRQ/exception exit with interrupts masked,
/// the hardirq accounting already dropped, and `regs` the live entry frame on
/// the interrupted task's own kernel stack.
/// # C: O(1) plus the work serviced
/// # Ctx: return-to-user
pub unsafe extern "C" fn irqentry_exit(regs: *mut u8) {
    let regs = regs as *mut UserRegs;
    if regs.is_null() { return; }
    // SAFETY: caller's contract — `regs` is a live entry frame.
    if !unsafe { user_mode(regs) } { return; }
    // A kernel thread has no user frame to deliver into even when the saved
    // mode says user (it never reaches here), and a task-less early-boot IRQ
    // has no signal state at all.
    if sched::live::current().is_none() { return; }
    // SAFETY: this fn's own contract is forwarded unchanged — `regs` is a live
    // entry frame, checked non-null and user-mode above, with a current task.
    let _ = unsafe { exit_to_user_mode_loop(regs, None, true) };
}

/// Return a fork child through its initial register frame.
///
/// # SAFETY: both fork trampolines mask interrupts after releasing the
/// scheduler handoff and pass their complete return frame on the task stack.
/// # C: O(1) plus the work serviced
#[no_mangle]
pub unsafe extern "C" fn oxide_fork_user_return(regs: *mut UserRegs) {
    // SAFETY: interrupts are masked and the incoming task owns its kernel stack.
    unsafe { exit_to_user_mode_loop(regs, None, false); }
}

/// Install the loop. Boot path, before the first interrupt can be taken from
/// user mode.
/// # SAFETY: called once from the single-CPU boot path.
/// # C: O(1)
pub unsafe fn install() {
    // SAFETY: `irqentry_exit` has the registry's ABI and 'static lifetime.
    unsafe { sched::exit_to_user::hook::set_hook(irqentry_exit); }
}
