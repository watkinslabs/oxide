// Linux `arch_do_signal_or_restart(regs)` (x86_64 and aarch64 alike):
// dequeue one signal, deliver it, and apply the
// syscall-restart decision. Called from the ONE return-to-user work loop, so
// an IRQ or exception return reaches exactly the same body a syscall return
// does — the point of B1471.
//
// Moved out of `dispatch/core.rs`, which used to be the only caller and the
// only return path with any signal check at all.

#![cfg(target_os = "oxide-kernel")]

use syscall::restart::RestartAction;
use super::UserRegs;

/// Linux `restore_saved_sigmask()`: a `rt_sigsuspend`/`pselect6`-style
/// temporary mask is put back on the way to userspace, but ONLY when no
/// handler ran — a handler must execute under the temporary mask and let
/// `rt_sigreturn` restore the saved one from its frame. One-shot: the flag is
/// consumed by whichever path gets there first.
/// # C: O(1)
#[inline]
fn restore_saved_sigmask() {
    if let Some(cur) = sched::live::current() { cur.restore_saved_sigmask(); }
}

/// Result of one `arch_do_signal_or_restart` call.
pub struct Outcome {
    /// The interrupted syscall's return value after the restart decision.
    pub rv:   i64,
    /// aarch64 only: the value the SVC epilogue loads into user x0 (the
    /// handler's first AAPCS64 argument), which it takes from the dispatcher's
    /// return rather than from the frame's x0 slot. `None` on every path that
    /// built no handler frame, and always `None` on x86_64 (rdi is seeded in
    /// the frame itself).
    pub arch_retval: Option<u64>,
}

/// One `arch_do_signal_or_restart` call. `rv` is the interrupted syscall's
/// return value and `from_syscall` Linux's `syscall_get_nr(regs) != -1` —
/// false on an interrupt or exception return, where there is no interrupted
/// syscall to restart and the return-value register holds an ordinary user
/// value that must not be rewritten.
///
/// # SAFETY: caller is the return-to-user work loop on the running task's own
/// kernel stack; `regs` is that return's live entry frame.
/// # C: O(1)
/// # Ctx: return-to-user, interrupts enabled
/// # Sleeps: yes — a job-control stop parks, and a faulting frame write can
pub unsafe fn do_signal_or_restart(regs: *mut UserRegs, rv: i64, from_syscall: bool) -> Outcome {
    if let Some(cur) = sched::live::current() {
        use core::sync::atomic::Ordering;
        if cur.security.jobctl.load(Ordering::Acquire) & sched::jobctl::TRAP_STOP != 0 {
            cur.security.jobctl.fetch_and(!sched::jobctl::TRAP_STOP, Ordering::AcqRel);
            if cur.traced_by.load(Ordering::Acquire) != 0 && cur.security.ptrace_seized.load(Ordering::Acquire) {
                let code = crate::s101_ptrace_uapi::event_stop_code(crate::s101_ptrace_uapi::EVENT_STOP);
                crate::ptrace::stop::notify(code, 0);
            }
        }
    }
    // Linux `get_signal`'s loop: a job-control stop, an ignored disposition
    // and a tracer-cancelled signal are consumed here and the next pending
    // signal is taken against the SAME interrupted syscall return. Only a
    // drained set reaches the no-handler restart (`crate::get_signal`).
    let taken = crate::get_signal::run(
        || {
            let p = crate::signal::take_lowest_pending()?;
            debug_ssh! { crate::signal_trace::deliver_taken(&p); }
            #[cfg(feature = "debug-zram-lifecycle")]
            crate::signal_trace::zram_lifecycle_deliver(&p);
            // The ptrace arm sits BETWEEN `dequeue_signal` and the disposition
            // switch, so the tracer sees the signal before any handler, SIG_IGN
            // or stop acts on it; `None` = cancelled or re-posted.
            Some(ptrace_signal(p))
        },
        |p| crate::get_signal::step(p.sig, p.handler),
        |p| sched::live::stop::stop_until_cont_sig(p.sig as u8),
    );
    let Some(p) = taken else {
        // Linux `arch_do_signal_or_restart` with `get_signal()` returning 0:
        // nothing left to deliver, so the interrupted call restarts. A blocking
        // syscall only emits ERESTART* when a deliverable signal existed, and
        // `take_lowest_pending` clears each pending bit it takes, so this
        // cannot spin. A stop builds no handler frame either: every ERESTART*
        // code restarts, ERESTART_RESTARTBLOCK through `restart_syscall(2)`.
        debug_ssh! { crate::signal_trace::deliver_blocked(); }
        restore_saved_sigmask();
        // SAFETY: forwarded contract — `regs` is the live entry frame.
        return unsafe { no_handler_restart(regs, rv, from_syscall) };
    };
    // Linux's restart decision (`handle_signal` vs `arch_do_signal_or_restart`)
    // keys on whether a HANDLER FRAME was actually built. A fatal SIG_DFL
    // takes the no-handler arm (it does not return).
    let handler_ran = crate::signal::runs_user_handler(&p);
    let sa_restart = (p.flags & crate::signal_dispatch::SA_RESTART) != 0;
    let action = if from_syscall {
        syscall::restart::signal_restart_action(rv, handler_ran, sa_restart)
    } else {
        RestartAction::None
    };
    // SAFETY: forwarded contract — `regs` is the live entry frame; the builder
    // rewrites only that frame and the user signal stack.
    let sig_rv = unsafe { crate::signal_dispatch::dispatch_pending(regs, &p, rv as u64, from_syscall) };
    // Linux `restore_saved_sigmask()` on the no-handler exits. A handler
    // delivery already consumed the flag inside `sigmask_to_save()` and folded
    // the saved mask into the frame `rt_sigreturn` restores, so this is a no-op
    // there — the flag is one-shot.
    restore_saved_sigmask();
    if handler_ran {
        // The frame `rt_sigreturn` restores now carries the post-decision
        // return value (`frame_user_return` inside `dispatch_pending`), so a
        // FURTHER signal delivered by a later pass of this loop must see that
        // value, not the consumed ERESTART* sentinel.
        let restarted = action == RestartAction::RestartSame;
        return Outcome {
            rv: syscall::restart::frame_user_return(rv, restarted),
            arch_retval: if sig_rv != 0 { Some(sig_rv) } else { None },
        };
    }
    // No handler frame: a fatal SIG_DFL, which `dispatch_pending` turns into a
    // thread-group exit.
    // SAFETY: forwarded contract — the live entry frame is owned here.
    unsafe { no_handler_restart(regs, rv, from_syscall) }
}

/// Linux `get_signal`'s ptrace arm plus `ptrace_signal`.
///
/// Fast path: one relaxed-ordering read of `traced_by`. An untraced task —
/// every task on a normal system — allocates nothing and takes one
/// never-taken branch, which is why the whole thing is behind a single
/// `stops_for_tracer` test rather than a call.
///
/// `None` = consumed; the `get_signal` loop dequeues again (the tracer cancelled the signal, or it
/// was re-posted because it is now blocked or the task is dying).
/// # Sleeps: yes when the task is traced — it parks in the stop.
/// # C: O(1) untraced; O(N_schedule) traced
fn ptrace_signal(p: crate::signal::PendingSignal) -> Option<crate::signal::PendingSignal> {
    use core::sync::atomic::Ordering;
    let Some(cur) = sched::live::current() else { return Some(p) };
    let traced = cur.traced_by.load(Ordering::Relaxed) != 0;
    let immutable = cur.sigactions_ref().is_immutable(p.sig);
    if !crate::s101_ptrace_sigstop::stops_for_tracer(traced, p.sig, immutable) { return Some(p); }
    let (outcome, info) = crate::ptrace::stop::signal_stop(p.sig, p.info);
    match outcome {
        crate::s101_ptrace_sigstop::Outcome::Suppress => None,
        crate::s101_ptrace_sigstop::Outcome::Requeue { sig } => {
            // `send_signal_locked(signr, info, current, type)` — the signal is
            // not lost, it is put back for a pass on which it is deliverable.
            let src = match info {
                Some(i) => sched::sigsend::SigSource::Info(i),
                None => sched::sigsend::SigSource::Kernel,
            };
            sched::live::send_sig_self_info(sig, src);
            None
        }
        // The disposition must be re-read for a SUBSTITUTED signal: the
        // handler, flags, sa_mask and restorer of the signal the tracer named
        // are what runs, not those of the one the tracee reported.
        crate::s101_ptrace_sigstop::Outcome::Deliver { sig, substituted } => {
            if !substituted { return Some(crate::signal::PendingSignal { info, ..p }); }
            Some(crate::signal::pending_for(sig, info))
        }
    }
}

/// Linux `arch_do_signal_or_restart`'s no-handler tail: apply the restart
/// action to the live frame, or normalize the sentinel away.
/// # SAFETY: `regs` is the caller's live entry frame.
/// # C: O(1)
unsafe fn no_handler_restart(regs: *mut UserRegs, rv: i64, from_syscall: bool) -> Outcome {
    if !from_syscall { return Outcome { rv, arch_retval: None }; }
    let action = syscall::restart::signal_restart_action(rv, false, false);
    // SAFETY: forwarded contract — the live entry frame is owned by this pass.
    if let Some(re) = unsafe { crate::dispatch::restart::apply(regs, action) } {
        // The frame was rewritten to re-enter a syscall; `re` seeds the
        // syscall-number register the re-executed instruction reads, so it must
        // reach the dispatcher's return slot unmodified.
        return Outcome { rv: re as i64, arch_retval: Some(re) };
    }
    Outcome { rv: syscall::restart::normalize_user_return(rv), arch_retval: None }
}
