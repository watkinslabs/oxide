// Interruptible-sleep signal triage — Linux `signal_pending_state(
// TASK_INTERRUPTIBLE, task)` plus `get_signal`'s job-control-stop arm,
// resolved into the ONE decision every sleeping syscall makes.
//
// nanosleep(2) (035), pause(2) (034) and clock_nanosleep(2) (230) each carried
// a private copy of this triage. The clock_nanosleep copy tested the RAW
// `sigpending & !sigmask`, so a signal Linux drops at send time
// (`sig_ignored`/`prepare_signal`: SIG_IGN, or SIG_DFL whose
// signal(7) default action is Ignore) truncated the sleep — a SIGWINCH
// terminal resize or a SIGURG cut every `clock_nanosleep` short. Lives on
// `Task` next to `deliverable_signals` so there is one owner, not four.

use super::Task;
use crate::signum::Signum;

/// What an interruptible sleeper must do about its pending set.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum SleepWake {
    /// Nothing the return path would act on — keep sleeping.
    None,
    /// A deliverable signal: abort the wait so the syscall-return tail runs
    /// Linux `get_signal` (handler frame, job-control stop, SIG_DFL terminate,
    /// or an ERESTART* restart decision).
    Deliver,
    /// Linux fake-signal work: task work or a freezer checkpoint must run
    /// before the syscall is restarted, but no userspace signal is delivered.
    Notify,
}

impl SleepWake {
    /// Whether an interruptible wait must return to the common user tail.
    /// # C: O(1)
    pub const fn interrupted(self) -> bool { !matches!(self, Self::None) }
}

impl Task {
    /// Work that sets Linux `TIF_SIGPENDING` without a queued signal: task
    /// work, a freezer request, or a pending `JOBCTL_TRAP_STOP` (PTRACE_INTERRUPT,
    /// a seized child's first trap). Each breaks an interruptible wait so the
    /// return-to-user tail can service it; none is fatal, so a killable wait
    /// sleeps on. # C: O(1)
    fn fake_signal_pending(&self) -> bool {
        use core::sync::atomic::Ordering;
        self.notified()
            || self.freeze_reasons.load(Ordering::Acquire) != 0
            || self.security.jobctl.load(Ordering::Acquire) & crate::jobctl::TRAP_STOP != 0
    }

    /// Linux's interruptible-sleep wake test, `signal_pending(current)`. The
    /// decision set is [`Task::deliverable_signals`] — the `sig_ignored`-
    /// filtered pending set — so an ignored signal never wakes the sleeper.
    ///
    /// A SIG_DFL job-control stop is *not* special here. `complete_signal` ->
    /// `signal_wake_up_state` sets TIF_SIGPENDING
    /// for SIGSTOP/SIGTSTP/SIGTTIN/SIGTTOU like any other signal, so
    /// `do_nanosleep`'s `while (t->task && !signal_pending(current))`
    /// and `sys_pause`'s
    /// `while (!signal_pending(current))` both EXIT
    /// on it. The stop is taken later, in `get_signal` -> `do_signal_stop`, on
    /// the way back to user mode — and `dequeue_signal` is the
    /// only place the pending bit clears. Handling the stop inside the park
    /// loop instead bypassed the interrupted tail entirely: `nanosleep(2)` never
    /// copied the remainder to `rmtp` and never armed the restart block, so a
    /// stop/cont pair silently skipped `restart_syscall(2)` (B1456).
    ///
    /// The sender honors the disposition at enqueue. Recheck pending signals
    /// here because an action or mask may have changed since enqueue.
    /// # C: O(N_sig)
    pub fn sleep_wake(&self) -> SleepWake {
        use core::sync::atomic::Ordering;
        if self.fake_signal_pending() { return SleepWake::Notify; }
        let deliverable = self.deliverable_signals();
        let unmasked = self.pending_signals() & !self.sigmask.load(Ordering::Acquire);
        let mut ignored = unmasked & !deliverable;
        // Both sets: an ignored PROCESS-directed signal left in
        // `shared_pending` would keep every thread of the group from parking.
        self.thread_group.flush_shared_mask(ignored);
        while ignored != 0 {
            let sig = ignored.trailing_zeros() + 1;
            ignored &= !(1u64 << (sig - 1));
            self.flush_pending_signal(sig as usize);
        }
        if deliverable == 0 { SleepWake::None } else { SleepWake::Deliver }
    }
}

/// Linux `TASK_INTERRUPTIBLE` vs `TASK_KILLABLE`, as
/// `signal_pending_state(state, current)` distinguishes them.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum WaitState {
    /// `TASK_UNINTERRUPTIBLE` — ordinary signals do not wake this wait.
    Uninterruptible,
    /// `TASK_INTERRUPTIBLE` — any deliverable signal ends the wait.
    Interruptible,
    /// `TASK_KILLABLE` (`TASK_WAKEKILL | TASK_UNINTERRUPTIBLE`) — only a
    /// fatal signal does.
    Killable,
}

impl WaitState {
    // Independent of signal policy and load accounting. Published with Sleeping.
    pub(crate) const NT_ALERTABLE_BIT: u8 = 0x80;
    const STATE_MASK: u8 = 0x30;
    const UNINTERRUPTIBLE_BIT: u8 = 0x00;
    const INTERRUPTIBLE_BIT: u8 = 0x10;
    const KILLABLE_BIT: u8 = 0x20;

    /// Encode the Linux sleep mask inside the task-state word.
    /// # C: O(1)
    pub const fn state_bits(self) -> u8 {
        match self {
            Self::Uninterruptible => Self::UNINTERRUPTIBLE_BIT,
            Self::Interruptible => Self::INTERRUPTIBLE_BIT,
            Self::Killable => Self::KILLABLE_BIT,
        }
    }

    /// Decode the signal wake mask from a task-state word.
    /// # C: O(1)
    pub const fn from_state_bits(bits: u8) -> Self {
        match bits & Self::STATE_MASK {
            Self::INTERRUPTIBLE_BIT => Self::Interruptible,
            Self::KILLABLE_BIT => Self::Killable,
            _ => Self::Uninterruptible,
        }
    }
}

/// The three exits of `___wait_event`. A typed outcome rather than a bare
/// `i64` so a caller physically cannot drop the interrupted case the way 46
/// hand-rolled loops did.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum WaitOutcome {
    /// The condition became true.
    Ready,
    /// `signal_pending_state()` held — Linux returns `-ERESTARTSYS` here,
    /// NEVER `-EINTR`. The syscall-return tail decides what userspace sees.
    Interrupted,
    /// The absolute deadline passed before the condition became true.
    TimedOut,
}

impl WaitOutcome {
    /// True for the one outcome that must not be treated as a normal result.
    /// # C: O(1)
    pub const fn interrupted(self) -> bool { matches!(self, WaitOutcome::Interrupted) }
}

/// Linux `signal_pending_state(state, p)`:
///
/// ```text
/// if (!(state & (TASK_INTERRUPTIBLE | TASK_WAKEKILL))) return 0;
/// if (!signal_pending(p)) return 0;
/// return (state & TASK_INTERRUPTIBLE) || __fatal_signal_pending(p);
/// ```
///
/// `signal_pending(p)` is [`Task::deliverable_signals`], the `sig_ignored`-
/// filtered set, or fake-signal work. `__fatal_signal_pending` is SIGKILL
/// ONLY — not SIGSTOP, which stops rather than kills, so a killable sleeper
/// must stay asleep across a job-control stop — and is tested whatever fake
/// work is also pending. A native NT thread's pending termination is fatal
/// for that thread alike: the terminated thread leaves every wait,
/// synchronous I/O included, to run it on its return to user mode.
/// # C: O(N_sig)
pub fn signal_pending_state(task: &Task, state: WaitState) -> bool {
    if matches!(state, WaitState::Uninterruptible) { return false; }
    let deliverable = task.deliverable_signals();
    let fatal = deliverable & Signum::Sigkill.bit() != 0 || task.nt_native_thread.pending_termination().is_some();
    match state {
        WaitState::Uninterruptible => false,
        WaitState::Interruptible => fatal || deliverable != 0 || task.fake_signal_pending(),
        WaitState::Killable => fatal,
    }
}

/// Linux `signal_pending(current)` as consumed by an interruptible wait.
///
/// The thread flag Linux calls `TIF_SIGPENDING` also stays set for fake-signal
/// work while a task is freezing. A wait loop that consults only the actual
/// deliverable signal bitmap wakes for the freezer, then immediately re-arms
/// and never reaches the return-to-user refrigerator.
/// # C: O(N_sig)
pub fn interruptible_work_pending(task: &Task) -> bool {
    signal_pending_state(task, WaitState::Interruptible)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::task::{SaHandler, SchedClass, Task};
    use crate::signum::Signum;
    use core::sync::atomic::Ordering;

    const SIG_IGN: u64 = 1;
    const HANDLER: u64 = 0x5555_7430;

    fn task() -> Task {
        Task::new_user(0x7430, "sigwake", SchedClass::Normal { weight: 1024 },
            vmm::AddressSpace::new(0).unwrap())
    }

    fn act(t: &Task, sig: Signum, handler: u64) {
        t.rt_sigaction(sig as usize, Some(SaHandler { handler, flags: 0, restorer: 0, mask: 0 })).unwrap();
    }

    fn raise(t: &Task, sig: Signum) { t.sigpending.fetch_or(sig.bit(), Ordering::Release); }

    /// Task work queued beside a SIGKILL (a termination kick) must not hide
    /// the fatal signal from a killable sleeper.
    #[test]
    fn fake_work_does_not_mask_a_fatal_signal() {
        let t = task();
        t.set_worker_notify();
        raise(&t, Signum::Sigkill);
        assert!(signal_pending_state(&t, WaitState::Killable));
        assert!(signal_pending_state(&t, WaitState::Interruptible));
        assert!(!signal_pending_state(&t, WaitState::Uninterruptible));
    }

    /// A native NT thread's pending termination ends a killable wait (a
    /// synchronous pipe read), as a fatal signal does.
    #[test]
    fn a_pending_nt_termination_is_fatal_for_its_thread() {
        let t = task();
        assert!(!signal_pending_state(&t, WaitState::Killable));
        {
            let mut state = t.nt_native_thread.lock();
            state.child = Some(crate::nt_native_thread::Child { creator: 1, generation: 1, phase: crate::nt_native_thread::Phase::Running,
                stack: 0x10000, size: 0x10000, start: 0x40_0000, parameter: 0, system: false });
            assert!(state.request_termination(0xc000_0005));
        }
        assert!(signal_pending_state(&t, WaitState::Killable));
        assert!(signal_pending_state(&t, WaitState::Interruptible));
        assert!(!signal_pending_state(&t, WaitState::Uninterruptible));
    }

    #[test]
    fn empty_pending_set_keeps_sleeping() {
        assert_eq!(task().sleep_wake(), SleepWake::None);
    }

    #[test]
    fn notify_signal_breaks_interruptible_waits_without_becoming_a_real_signal() {
        let t = task();
        t.set_worker_notify();
        assert_eq!(t.sleep_wake(), SleepWake::Notify);
        assert!(t.sleep_wake().interrupted());
        assert!(signal_pending_state(&t, WaitState::Interruptible));
        assert!(!signal_pending_state(&t, WaitState::Killable));
        assert_eq!(t.deliverable_signals(), 0);
    }

    #[test]
    fn a_freezer_request_has_the_fake_signal_wake_shape() {
        let t = task();
        t.freeze_reasons.store(crate::freeze_reason::CGROUP, Ordering::Release);

        assert_eq!(t.sleep_wake(), SleepWake::Notify);
        assert!(signal_pending_state(&t, WaitState::Interruptible));
        assert!(!signal_pending_state(&t, WaitState::Killable));
        assert!(!signal_pending_state(&t, WaitState::Uninterruptible));
        assert_eq!(t.deliverable_signals(), 0);
        assert!(interruptible_work_pending(&t),
            "a signal-less freezer wake must break an interruptible syscall wait");
    }

    /// PTRACE_INTERRUPT on a seized tracee parked in an interruptible wait:
    /// the trap latch alone must end the wait (no signal is queued), but a
    /// killable or uninterruptible wait is untouched.
    #[test]
    fn pending_trap_stop_breaks_interruptible_waits_only() {
        let t = task();
        t.security.jobctl.fetch_or(crate::jobctl::TRAP_STOP, Ordering::Release);
        assert_eq!(t.sleep_wake(), SleepWake::Notify);
        assert!(signal_pending_state(&t, WaitState::Interruptible));
        assert!(!signal_pending_state(&t, WaitState::Killable));
        assert!(!signal_pending_state(&t, WaitState::Uninterruptible));
        assert_eq!(t.deliverable_signals(), 0, "no SIGSTOP is queued by an interrupt");
    }

    #[test]
    fn default_ignored_signals_never_truncate_a_sleep() {
        // Linux SIG_KERNEL_IGNORE_MASK:
        // SIGCHLD, SIGCONT, SIGWINCH, SIGURG are dropped at send time, so a
        // terminal resize can never cut a sleep short.
        for sig in [Signum::Sigwinch, Signum::Sigurg, Signum::Sigchld, Signum::Sigcont] {
            let t = task();
            raise(&t, sig);
            assert_eq!(t.sleep_wake(), SleepWake::None, "sig={sig:?}");
            assert_eq!(t.sigpending.load(Ordering::Acquire) & sig.bit(), 0,
                "an ignored signal must not stay pending");
        }
    }

    #[test]
    fn explicitly_ignored_signal_never_truncates_a_sleep() {
        let t = task();
        act(&t, Signum::Sigusr1, SIG_IGN);
        raise(&t, Signum::Sigusr1);
        assert_eq!(t.sleep_wake(), SleepWake::None);
    }

    #[test]
    fn caught_signal_wakes_the_sleeper() {
        let t = task();
        act(&t, Signum::Sigusr1, HANDLER);
        raise(&t, Signum::Sigusr1);
        assert_eq!(t.sleep_wake(), SleepWake::Deliver);
        assert_ne!(t.sigpending.load(Ordering::Acquire) & Signum::Sigusr1.bit(), 0,
            "the return tail dequeues it, not the sleeper");
    }

    #[test]
    fn masked_signal_does_not_wake_but_unblockable_ones_do() {
        let t = task();
        act(&t, Signum::Sigusr1, HANDLER);
        t.set_current_blocked(Signum::Sigusr1.bit());
        raise(&t, Signum::Sigusr1);
        assert_eq!(t.sleep_wake(), SleepWake::None);
        raise(&t, Signum::Sigkill);
        assert_eq!(t.sleep_wake(), SleepWake::Deliver);
    }

    #[test]
    fn a_fully_masked_task_is_still_killable() {
        // Linux strips SIGKILL/SIGSTOP from every mask install, so
        // `pending & ~blocked` always shows them. A raw `sigmask` write must
        // not be able to make a sleeper unkillable.
        let t = task();
        t.sigmask.store(u64::MAX, Ordering::Release);
        raise(&t, Signum::Sigkill);
        assert_eq!(t.sleep_wake(), SleepWake::Deliver);
        // SIGSTOP is unblockable too, and it ends the wait like any other
        // signal — `signal_pending` does not distinguish the stop.
        let t = task();
        t.sigmask.store(u64::MAX, Ordering::Release);
        raise(&t, Signum::Sigstop);
        assert_eq!(t.sleep_wake(), SleepWake::Deliver);
    }

    #[test]
    fn default_stop_signal_ends_the_wait_and_stays_pending_for_the_tail() {
        // B1456: the sleeper must NOT consume the stop. `dequeue_signal`
        // inside `get_signal` is the only consumer, and
        // the syscall-return tail is what runs `do_signal_stop` — a sleeper
        // that swallowed the bit left the tail nothing to stop on, so the
        // ERESTART* restart decision never ran.
        for sig in [Signum::Sigstop, Signum::Sigtstp, Signum::Sigttin, Signum::Sigttou] {
            let t = task();
            raise(&t, sig);
            assert_eq!(t.sleep_wake(), SleepWake::Deliver, "sig={sig:?}");
            assert_ne!(t.sigpending.load(Ordering::Acquire) & sig.bit(), 0,
                "the return tail dequeues the stop, not the sleeper");
        }
        // A caught SIGTSTP is an ordinary delivery; same verdict either way.
        let t = task();
        act(&t, Signum::Sigtstp, HANDLER);
        raise(&t, Signum::Sigtstp);
        assert_eq!(t.sleep_wake(), SleepWake::Deliver);
    }

    #[test]
    fn an_ignored_signal_never_hides_a_deliverable_one() {
        // SIGWINCH (ignored) must not mask SIGUSR1's delivery, and a mixed
        // caught + default-stop set still ends the wait exactly once.
        let t = task();
        act(&t, Signum::Sigusr1, HANDLER);
        raise(&t, Signum::Sigwinch);
        raise(&t, Signum::Sigusr1);
        assert_eq!(t.sleep_wake(), SleepWake::Deliver);
        let t = task();
        act(&t, Signum::Sigusr1, HANDLER);
        raise(&t, Signum::Sigtstp);   // 20, default stop
        raise(&t, Signum::Sigusr1);   // 10, caught
        assert_eq!(t.sleep_wake(), SleepWake::Deliver);
    }

    #[test]
    fn an_empty_pending_set_ends_neither_kind_of_wait() {
        let t = task();
        assert!(!signal_pending_state(&t, WaitState::Interruptible));
        assert!(!signal_pending_state(&t, WaitState::Killable));
    }

    #[test]
    fn a_caught_signal_ends_an_interruptible_wait_but_not_a_killable_one() {
        let t = task();
        act(&t, Signum::Sigusr1, HANDLER);
        raise(&t, Signum::Sigusr1);
        assert!(signal_pending_state(&t, WaitState::Interruptible));
        // `(state & TASK_INTERRUPTIBLE) || __fatal_signal_pending(p)` — a killable
        // sleeper ignores everything that is not SIGKILL.
        assert!(!signal_pending_state(&t, WaitState::Killable));
    }

    #[test]
    fn sigkill_ends_both_kinds() {
        let t = task();
        raise(&t, Signum::Sigkill);
        assert!(signal_pending_state(&t, WaitState::Interruptible));
        assert!(signal_pending_state(&t, WaitState::Killable));
    }

    #[test]
    fn sigstop_is_not_fatal_so_a_killable_wait_survives_a_job_control_stop() {
        // `__fatal_signal_pending` tests SIGKILL ONLY.
        // SIGSTOP stops the task rather than killing it, so a killable sleeper
        // must stay asleep across it — treating UNBLOCKABLE (KILL|STOP) as fatal
        // would end uninterruptible waits on a plain job-control stop.
        let t = task();
        raise(&t, Signum::Sigstop);
        assert!(signal_pending_state(&t, WaitState::Interruptible));
        assert!(!signal_pending_state(&t, WaitState::Killable));
    }

    #[test]
    fn an_ignored_signal_ends_neither_kind() {
        // `signal_pending(p)` is the `sig_ignored`-filtered set, so SIG_IGN and
        // the default-ignore dispositions never wake a sleeper at all.
        let t = task();
        act(&t, Signum::Sigusr1, SIG_IGN);
        raise(&t, Signum::Sigusr1);
        for sig in [Signum::Sigwinch, Signum::Sigurg, Signum::Sigchld] { raise(&t, sig); }
        assert!(!signal_pending_state(&t, WaitState::Interruptible));
        assert!(!signal_pending_state(&t, WaitState::Killable));
    }

    #[test]
    fn a_masked_signal_ends_neither_kind_but_a_masked_sigkill_still_kills() {
        use core::sync::atomic::Ordering;
        let t = task();
        act(&t, Signum::Sigusr1, HANDLER);
        t.set_current_blocked(Signum::Sigusr1.bit());
        raise(&t, Signum::Sigusr1);
        assert!(!signal_pending_state(&t, WaitState::Interruptible));
        // SIGKILL can never be blocked, so a fully-masked task stays killable.
        t.sigmask.store(u64::MAX, Ordering::Release);
        raise(&t, Signum::Sigkill);
        assert!(signal_pending_state(&t, WaitState::Killable));
    }

    #[test]
    fn the_interrupted_outcome_is_the_only_one_flagged_for_restart() {
        assert!(WaitOutcome::Interrupted.interrupted());
        assert!(!WaitOutcome::Ready.interrupted());
        assert!(!WaitOutcome::TimedOut.interrupted());
    }
}
