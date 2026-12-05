// Fatal-signal termination of the running task (Linux `get_signal`'s
// `do_group_exit(signo)` reached from an unresolvable fault rather than from
// the syscall-return tail). Split out of `zombies.rs` per `08§7`.

use core::sync::atomic::Ordering;

use crate::live::runqueue::RqIrq;
use sync::IrqGate;

/// Terminate the CURRENT task as if killed by signal `sig` (default fatal
/// action) and schedule away — DIVERGES. The page-fault handler calls this
/// when a USER-mode fault is unresolvable: Linux delivers SIGSEGV/SIGBUS whose
/// default action terminates the faulting process; the kernel must kill that
/// ONE task, never halt the machine. Mirrors `sys_exit`'s teardown so the
/// parent reaps it (wait status = `sig | 0x100`, "killed by signal") and the
/// system keeps running past a single service's bad-pointer crash.
/// # Context
/// Runs on the current task's process stack outside interrupt accounting.
/// Exception return can enter with local IRQs masked.
/// # C: O(N_tasks) reparent + O(log N) schedule
pub fn terminate_current_with_signal(sig: u8) -> ! {
    // Linux fatal default actions are group-fatal (`get_signal` ->
    // `do_group_exit(signo)`): latch the group exit code FIRST so every
    // sibling — and the leader, which dies from the SIGKILL posted below —
    // reports THIS signal rather than SIGKILL, then zap.
    let requested = crate::signum::killed_status(sig as u32);
    hal::kassert!(!crate::preempt::in_atomic(), "fatal exit in atomic context");
    // SAFETY: fatal processing has returned to the task stack and owns no
    // atomic locks. Restore the entry IRQ state before the final schedule.
    let flags = unsafe { RqIrq::save_enable() };
    if let Some(task) = crate::live::current() {
        crate::timers::clear_process_timers(task);
        let decision = task.thread_group.group_exit(requested);
        if decision.zap { crate::live::zap_other_threads(); }
        let status = decision.status;
        crate::cpustat::settle_current_runtime();
        task.thread_group.latch_final_exit(status);
        task.exit_status.store(status, Ordering::Release);
        crate::live::vfork_done(task); // clear + wake a parked vfork parent (signal-death)
        crate::cgroup::exit_task(task);
        crate::task_work::run(task);
        // Robust-futex recovery (Linux do_exit -> exit_robust_list): a
        // thread killed by a fatal signal while holding a robust mutex must
        // mark it FUTEX_OWNER_DIED and wake a waiter, else a peer blocked on
        // that lock hangs forever. MUST run before replace_mm below (the
        // walk reads the dying task's still-mapped user list). Routed via
        // the sched hook because the walk body lives in `ipc`.
        let rl = task.security.robust_list_head.load(Ordering::Acquire);
        if rl != 0 {
            let vt = task.security.vtid.load(Ordering::Acquire);
            let owner_tid = if vt != 0 { vt } else { task.tid };
            crate::live::run_robust_exit(rl, owner_tid);
        }
        // PI-futex ownership handoff (Linux do_exit -> exit_pi_state_list).
        // Runs for EVERY dying thread, robust list or not: the kernel's own
        // PI ownership records are what release a PTHREAD_PRIO_INHERIT
        // mutex to the next waiter with FUTEX_OWNER_DIED. Same mm-still-
        // mapped requirement as the robust walk above.
        crate::live::run_pi_exit(task);
        // NT mutants this thread still owns are abandoned (the next acquirer
        // takes them with an abandoned-wait status instead of blocking forever
        // on a dead owner) and its pending NT I/O is cancelled.
        crate::nt_object::nt_thread_exited(&task);
        // SysV SEM_UNDO recovery (Linux do_exit -> exit_sem). Every dying
        // task runs it: the list is shared by CLONE_SYSVSEM and refcounted,
        // so this drops only THIS task's reference and the adjustments are
        // applied by whichever holder happens to be last.
        let vtg = task.security.vtgid.load(Ordering::Acquire);
        let tg = task.tgid.load(Ordering::Acquire);
        crate::live::run_sysvsem_exit(&task.security.sysvsem_undo,
            if vtg != 0 { vtg } else { tg });
        // Final `put_cred` for the keyring state (Linux `exit_creds`). A
        // task killed by a fatal signal strands exactly the same thread
        // keyring, assumed authority and session reference as one that
        // called `exit(2)`, and a recycled tid would then inherit them.
        // Runs before `mark_done` so the group-dead test still counts this
        // thread live.
        crate::live::run_keyring_exit(task);
        // Registered io_uring rings are dropped alongside the fd table:
        // the array holds file references of its own, so leaving them
        // pinned would keep a ring alive past the task that registered it.
        task.cancel_io_uring_work();
        // SAFETY: this running task owns its MM slot; I/O access is drained.
        unsafe { task.replace_mm(None); }
        task.io_uring_rings_drain();
        // SAFETY: this running task owns its descriptor-table slot, and its
        // user mappings have retired before the open files close.
        unsafe { task.replace_fd_table(None); }
        task.exit_fs();
        // Linux `do_exit`: `if (group_dead) disassociate_ctty(1)`. A
        // session leader killed by a fatal signal owes its session the
        // same hangup as one that called `exit(2)` — the SIGSEGV of a
        // login shell must still SIGHUP its foreground job and revoke the
        // line, or the next session inherits a live handle on it.
        crate::live::run_disassociate_ctty(task);
        super::reparent_children(task.tid);
        task.release_exit_namespaces();
        crate::task_work::close(task);
        crate::live::mark_done(task);
        // A non-leader thread is auto-released in the switch tail. The
        // group leader publishes the process exit and SIGCHLD once the
        // group-fatal signal reaches it.
        if task.tid == task.tgid.load(Ordering::Acquire) {
            super::signal_child_exit(task);
        }
    }
    // SAFETY: no further sleepable teardown. Restore the original task-frame
    // mask before yielding its processor for the final time.
    unsafe { RqIrq::restore(flags); }
    // SAFETY: task-stack scheduler safe point, with the task marked dead.
    unsafe { crate::live::schedule(); }
    loop { core::hint::spin_loop(); }
}
