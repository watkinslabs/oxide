// Hosted proof of the job-control / ptrace-trap latch rules. Every case here
// is a behaviour a tracer or a shell can observe, not an internal invariant.

use super::*;
use crate::exit::notify::{Cldstop, CLD_CONTINUED, CLD_STOPPED};

// --- who is told, and with which si_code -----------------------------------

#[test]
fn a_ptrace_stop_is_reported_to_the_tracer_as_trapped() {
    assert_eq!(stop_si_code(StopKind::Ptrace), Cldstop::Trapped);
    // A ptrace stop completes no group stop, so the tracer is its only
    // audience however the tracee is parented.
    for reparented in [false, true] {
        assert_eq!(stop_audience(true, false, reparented),
            StopAudience { tracer: true, real_parent: false });
    }
}

#[test]
fn a_job_control_stop_is_reported_to_the_real_parent_as_stopped() {
    assert_eq!(stop_si_code(StopKind::JobControl), Cldstop::Stopped);
    assert_eq!(stop_audience(false, true, false),
        StopAudience { tracer: false, real_parent: true });
}

#[test]
fn the_three_si_codes_are_the_uapi_numbers() {
    assert_eq!(CLD_STOPPED, 5);
    assert_eq!(CLD_CONTINUED, 6);
    assert_eq!(CLD_TRAPPED, 4);
}

// --- CLD_CONTINUED is a SIGCONT event only ---------------------------------

#[test]
fn only_a_real_sigcont_out_of_a_job_control_stop_is_a_continue_event() {
    assert_eq!(resume_notify(StopKind::JobControl, WakeKind::Cont), Some(Cldstop::Continued));
    assert!(records_continued(WakeKind::Cont));
}

#[test]
fn a_ptrace_resume_posts_no_continue_event() {
    // The regression this file exists for: PTRACE_CONT / PTRACE_SYSCALL /
    // PTRACE_SINGLESTEP / PTRACE_DETACH used to post SIGCHLD/CLD_CONTINUED to
    // the tracee's REAL parent on every single step, and to raise a
    // wait4(WCONTINUED) event that never happened.
    for kind in [StopKind::Ptrace, StopKind::JobControl] {
        assert_eq!(resume_notify(kind, WakeKind::PtraceResume), None, "{kind:?}");
    }
    assert!(!records_continued(WakeKind::PtraceResume));
}

#[test]
fn a_kill_wake_posts_no_continue_event() {
    for kind in [StopKind::Ptrace, StopKind::JobControl] {
        assert_eq!(resume_notify(kind, WakeKind::Kill), None, "{kind:?}");
    }
    assert!(!records_continued(WakeKind::Kill));
}

#[test]
fn a_sigcont_out_of_a_ptrace_stop_is_not_a_continue_event_either() {
    // The tracee is TRACED, so its stop was never reported as CLD_STOPPED and
    // there is no stop for a CLD_CONTINUED to be the counterpart of.
    assert_eq!(resume_notify(StopKind::Ptrace, WakeKind::Cont), None);
}

// --- latch mutators --------------------------------------------------------

#[test]
fn set_pending_refuses_to_arm_a_dying_task() {
    assert_eq!(set_pending(0, STOP_PENDING, true), None);
    assert_eq!(set_pending(0, TRAP_STOP, true), None);
    assert_eq!(set_pending(0, TRAP_NOTIFY, true), None);
    // LISTENING alone is not a trap arm, so it is still allowed.
    assert_eq!(set_pending(0, LISTENING, true), Some(LISTENING));
}

#[test]
fn set_pending_records_only_the_newest_group_stop_signal() {
    let armed = set_pending(0, STOP_PENDING | 19, false).unwrap();
    assert_eq!(armed & STOP_SIGMASK, 19);
    let rearmed = set_pending(armed, STOP_PENDING | 20, false).unwrap();
    // Not 19 | 20 == 31, which is not a signal number at all.
    assert_eq!(rearmed & STOP_SIGMASK, 20);
}

#[test]
fn clearing_stop_pending_also_clears_the_signal_and_the_counter_debt() {
    let armed = STOP_PENDING | STOP_CONSUME | 19 | TRAP_STOP;
    let cleared = clear_pending(armed, STOP_PENDING);
    assert_eq!(cleared & STOP_SIGMASK, 0);
    assert_eq!(cleared & STOP_CONSUME, 0);
    // An unrelated trap survives.
    assert_eq!(cleared & TRAP_STOP, TRAP_STOP);
}

// --- group-stop completion -------------------------------------------------

#[test]
fn the_last_thread_to_stop_completes_the_group_stop() {
    let t1 = participate_group_stop(STOP_PENDING | STOP_CONSUME, 2, false);
    assert_eq!(t1.count, 1);
    assert!(!t1.completed, "one thread of two still running");
    let t2 = participate_group_stop(STOP_PENDING | STOP_CONSUME, t1.count, false);
    assert_eq!(t2.count, 0);
    assert!(t2.completed, "the last thread completes the group stop");
}

#[test]
fn a_thread_that_already_paid_cannot_complete_the_stop_twice() {
    // A tracee re-stopped by its tracer re-enters the stop with the debt
    // already consumed; decrementing again would report a second CLD_STOPPED
    // for one group stop.
    let paid = participate_group_stop(STOP_PENDING | STOP_CONSUME, 1, false);
    assert!(paid.completed);
    assert_eq!(paid.jobctl & STOP_CONSUME, 0, "the debt is settled");
    let again = participate_group_stop(paid.jobctl, paid.count, true);
    assert!(!again.completed);
    assert_eq!(again.count, 0);
}

#[test]
fn participating_always_clears_stop_pending() {
    for jc in [STOP_PENDING | STOP_CONSUME | 19, STOP_PENDING | 19] {
        assert_eq!(participate_group_stop(jc, 3, false).jobctl & STOP_PENDING, 0);
    }
}

// --- PTRACE_LISTEN ---------------------------------------------------------

#[test]
fn listen_sets_only_the_listening_bit() {
    // LISTEN arms no trap: the tracee is already parked in one. The bit's only
    // job is to make an asynchronous event WAKE the tracee so it can re-report.
    let jc = listen(0);
    assert_eq!(jc & LISTENING, LISTENING);
    assert_eq!(jc & TRAP_MASK, 0, "LISTEN arms no trap of its own");
}

#[test]
fn the_re_trap_condition_is_the_trap_latch_not_listening() {
    // A tracee woken with TRAP_NOTIFY still set holds an event nobody has been
    // told about, so it re-enters the trap — whether or not LISTENING survived.
    assert!(wake_retraps(TRAP_NOTIFY, WakeKind::Cont));
    assert!(wake_retraps(TRAP_NOTIFY | LISTENING, WakeKind::Cont));
    assert!(!wake_retraps(LISTENING, WakeKind::Cont), "nothing latched to report");
}

#[test]
fn leaving_a_trap_drops_listening_so_listen_is_per_stop() {
    // The tracer must re-issue PTRACE_LISTEN after each report; the tracee
    // clears the bit on its way out, not the tracer on resume.
    let jc = stop_exit_clears(listen(0) | TRACED);
    assert_eq!(jc & LISTENING, 0);
    assert_eq!(jc & TRACED, 0);
}

#[test]
fn entering_a_trap_settles_the_latch_that_asked_for_it() {
    // Any trap clears a pending TRAP_STOP; only a trap REPORTING
    // PTRACE_EVENT_STOP also clears the TRAP_NOTIFY whose event it announces.
    let armed = TRAP_STOP | TRAP_NOTIFY;
    assert_eq!(trap_entry_clears(armed, false) & TRAP_MASK, TRAP_NOTIFY);
    assert_eq!(trap_entry_clears(armed, true) & TRAP_MASK, 0);
}

#[test]
fn listen_re_traps_immediately_when_the_event_already_landed() {
    // The race PTRACE_LISTEN must close: the event arrived between the tracee
    // entering the trap and the tracer issuing LISTEN, so nothing further is
    // coming to wake it.
    assert!(retrap_pending(TRAP_NOTIFY));
    assert!(!retrap_pending(TRAP_STOP | LISTENING));
}

#[test]
fn trap_notify_only_wakes_a_listening_tracee() {
    let (jc, wake) = trap_notify(TRAP_STOP);
    assert_eq!(jc & TRAP_NOTIFY, TRAP_NOTIFY);
    assert!(!wake, "an ordinarily-stopped tracee keeps sleeping until its tracer resumes it");
    let (jc, wake) = trap_notify(TRAP_STOP | LISTENING);
    assert_eq!(jc & TRAP_NOTIFY, TRAP_NOTIFY);
    assert!(wake, "a LISTENING tracee is woken so it can re-report the stop");
}

#[test]
fn a_tracers_resume_clears_traced_and_nothing_else() {
    // The trap latch is the TRACEE's to settle as it leaves the stop. A tracer
    // that cleared it here would discard an event not yet reported.
    let jc = TRACED | TRAP_NOTIFY | LISTENING | STOP_PENDING;
    let after = resume_clears(jc);
    assert_eq!(after & TRACED, 0);
    assert_eq!(after & (TRAP_NOTIFY | LISTENING | STOP_PENDING),
               TRAP_NOTIFY | LISTENING | STOP_PENDING);
    assert!(!wake_retraps(jc, WakeKind::PtraceResume), "a tracer's own resume never re-traps");
}

#[test]
fn a_fatal_signal_is_never_swallowed_by_listen() {
    // A LISTENING tracee must still be killable — re-trapping a SIGKILL wake
    // would make PTRACE_LISTEN a way to make a process immortal.
    let jc = listen(0) | TRAP_NOTIFY;
    assert!(!wake_retraps(jc, WakeKind::Kill));
}

#[test]
fn a_completed_group_stop_is_not_reported_a_second_time() {
    // SIGNAL_STOP_STOPPED: a thread joining a stop the group already completed
    // owes nobody another CLD_STOPPED.
    let fresh = participate_group_stop(STOP_PENDING | STOP_CONSUME, 1, false);
    assert!(fresh.completed);
    let joiner = participate_group_stop(STOP_PENDING | STOP_CONSUME, 1, true);
    assert!(!joiner.completed, "the group stop was already reported");
}

// --- the counter as the thread group actually drives it --------------------

#[test]
fn a_threaded_group_reports_one_cld_stopped_not_one_per_thread() {
    // Drives the REAL storage (`ThreadGroup::join_group_stop`) with the same
    // debt-arming the stop path does, so this proves the counter is consumed,
    // not merely computed.
    use crate::task::{SchedClass, Task};
    let leader = Task::new(7701, "grp", SchedClass::Normal { weight: 1024 });
    let tg = &leader.thread_group;
    tg.commit_member();
    tg.commit_member();
    let live = tg.live_count();
    assert!(live >= 3, "three threads in the group, got {live}");
    let mut reports = 0;
    for _ in 0..live {
        // Each thread arrives with a fresh debt, exactly as a park does.
        let step = tg.join_group_stop(STOP_PENDING | STOP_CONSUME);
        if step.completed { reports += 1; }
    }
    assert_eq!(reports, 1, "one ^Z owes the shell exactly one SIGCHLD");
    assert_eq!(tg.group_stop_count(), 0);
}

#[test]
fn a_sigcont_resets_the_tally_so_the_next_stop_counts_from_full() {
    use crate::task::{SchedClass, Task};
    let leader = Task::new(7702, "grp", SchedClass::Normal { weight: 1024 });
    let tg = &leader.thread_group;
    tg.commit_member();
    let live = tg.live_count();
    // A partial stop: one thread parked, the rest had not yet.
    assert!(!tg.join_group_stop(STOP_PENDING | STOP_CONSUME).completed);
    assert_eq!(tg.group_stop_count(), live - 1);
    tg.end_group_stop();
    // The next stop must re-seed, not resume the half-finished tally — which
    // would report CLD_STOPPED a thread early.
    assert!(!tg.join_group_stop(STOP_PENDING | STOP_CONSUME).completed || live == 1);
    assert_eq!(tg.group_stop_count(), live - 1);
}

/// A tracer learns of every stop of its tracee; the real parent learns only of
/// a completed group stop. Emitting one notification to one target left one of
/// the two parents uninformed at every stop a traced task took.
#[test]
fn a_traced_stop_reaches_the_tracer_and_the_real_parent_independently() {
    // Untraced: the plain group-stop rule, and only on completion.
    assert_eq!(stop_audience(false, true, false),
        StopAudience { tracer: false, real_parent: true });
    assert_eq!(stop_audience(false, false, false), StopAudience::none());

    // Traced by a separate debugger: the tracer hears every stop, and the
    // shell that started the job still hears the ^Z that completed it.
    assert_eq!(stop_audience(true, true, true),
        StopAudience { tracer: true, real_parent: true });
    // A stop that completed no group stop is the tracer's business alone.
    assert_eq!(stop_audience(true, false, true),
        StopAudience { tracer: true, real_parent: false });

    // Traced by its own real parent: one recipient, so the group-stop report
    // must not be sent to that same process a second time.
    assert_eq!(stop_audience(true, true, false),
        StopAudience { tracer: true, real_parent: false });
    assert_eq!(stop_audience(true, false, false),
        StopAudience { tracer: true, real_parent: false });
}

/// Continuing is per-process: the real parent is always told, and a separate
/// tracer of the GROUP LEADER is told too.
#[test]
fn a_continue_always_reaches_the_real_parent_and_a_separate_tracer_too() {
    assert_eq!(continued_audience(false),
        StopAudience { tracer: false, real_parent: true });
    assert_eq!(continued_audience(true),
        StopAudience { tracer: true, real_parent: true });
    assert!(continued_audience(false).any());
}

/// The audience is orthogonal to the resume rule: a ptrace resume and a kill
/// wake are not continue events at all, so no audience is ever consulted.
#[test]
fn only_a_real_sigcont_produces_a_continue_report() {
    assert_eq!(resume_notify(StopKind::JobControl, WakeKind::Cont), Some(Cldstop::Continued));
    for (kind, wake) in [
        (StopKind::JobControl, WakeKind::PtraceResume),
        (StopKind::JobControl, WakeKind::Kill),
        (StopKind::Ptrace, WakeKind::Cont),
        (StopKind::Ptrace, WakeKind::PtraceResume),
        (StopKind::Ptrace, WakeKind::Kill),
    ] {
        assert_eq!(resume_notify(kind, wake), None);
    }
}

/// PTRACE_INTERRUPT only latches TRAP_STOP; it wakes the tracee out of its
/// current trap only when the tracer is LISTENing, and a woken LISTENer
/// re-traps on the latch instead of running on.
#[test]
fn interrupt_latches_trap_stop_and_wakes_only_a_listener() {
    let (jc, wake) = interrupt(0);
    assert_eq!(jc, TRAP_STOP);
    assert!(!wake);
    let (jc, wake) = interrupt(listen(TRACED));
    assert_ne!(jc & TRAP_STOP, 0);
    assert!(wake);
    assert!(wake_retraps(jc, WakeKind::Cont), "listener re-traps to report the interrupt");
    assert_eq!(jc & STOP_SIGMASK, 0, "no stop signal is involved");
}
