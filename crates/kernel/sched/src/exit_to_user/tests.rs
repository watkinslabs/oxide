// Host tests for the return-to-user work-loop rules. This module is NOT
// target-gated (CLAUDE.md phantom-test rule), so `cargo test -p sched
// exit_to_user` really runs it — verified by breaking an assertion and
// watching the pass count drop.

use super::*;
use crate::live::sigpend::Signum;
use crate::task::SchedClass;

fn bit(s: Signum) -> u64 { 1u64 << (s as u64 - 1) }
fn task() -> crate::Task { crate::Task::new(1, "exit-work", SchedClass::Normal { weight: 1024 }) }

#[test]
fn an_rseq_event_enters_once_but_never_keeps_the_loop_spinning() {
    // Linux raises TIF_RSEQ only for an event (normally a context switch),
    // excludes it from the body loop, then consumes it once afterward.
    let t = task();
    set(&t, work::RSEQ);
    let w = snapshot(&t);
    assert_eq!(w, work::RSEQ);
    assert!(!has_work(w), "an event handled after the loop must not earn a body pass");
    assert!(!should_continue(w, 0));
    assert!(enters_loop(w));
    assert!(runs_on_return(true, w));
    assert!(take(&t, work::RSEQ));
    assert_eq!(snapshot(&t), 0);
}

#[test]
fn notify_resume_is_likewise_never_a_reason_to_loop_forever() {
    // Same shape, other bit: whatever sets it must also clear it. Nothing on
    // this port raises `NOTIFY_RESUME`, so if it ever appears it is a bug —
    // but it is in the loop mask because Linux's `resume_user_mode_work()`
    // does clear `_TIF_NOTIFY_RESUME` itself.
    let w = work::NOTIFY_RESUME;
    assert_eq!(w, work::NOTIFY_RESUME);
    assert!(has_work(w));
    // The bound is the backstop that turns a mis-wired producer into a
    // complaint rather than a hard hang with interrupts enabled.
    assert!(!should_continue(w, MAX_PASSES));
}

#[test]
fn kernel_mode_return_never_runs_the_loop() {
    // Linux `irqentry_exit`: the user_mode(regs) arm is the ONLY one that
    // reaches `exit_to_user_mode_loop`. An IRQ that interrupted kernel code
    // must not deliver a signal or the handler frame lands over kernel state.
    let w = work::NEED_RESCHED | work::SIGPENDING | work::NOTIFY_RESUME | work::RSEQ;
    assert!(has_work(w), "work is genuinely pending");
    assert!(!runs_on_return(false, w), "kernel-mode return must skip the loop");
    assert!(runs_on_return(true, w), "user-mode return with work must run it");
}

#[test]
fn no_work_means_no_loop_even_from_user() {
    let w = 0;
    assert_eq!(w, 0);
    assert!(!has_work(w));
    assert!(!runs_on_return(true, w));
}

#[test]
fn a_freezer_request_enters_only_the_user_return_loop() {
    let w = work::FREEZE;
    assert_eq!(w, work::FREEZE);
    assert!(runs_on_return(true, w));
    assert!(!runs_on_return(false, w),
        "a kernel-mode IRQ return is not a lock-free freezer checkpoint");
}

#[test]
fn canonical_word_updates_do_not_clobber_other_work() {
    let t = task();
    assert_eq!(snapshot(&t), 0);
    for b in [work::NEED_RESCHED, work::SIGPENDING, work::NOTIFY_SIGNAL,
              work::NOTIFY_RESUME, work::RSEQ, work::FREEZE, work::NT] {
        set(&t, b);
    }
    assert_eq!(snapshot(&t), work::MASK);
    assert!(take(&t, work::NEED_RESCHED));
    assert_eq!(snapshot(&t), work::MASK & !work::NEED_RESCHED);
    clear(&t, work::MASK);
    assert_eq!(snapshot(&t), 0);
}

#[test]
fn nt_personality_owns_its_standing_return_hook_bit() {
    let t = task();
    t.set_nt_personality(true);
    assert_eq!(snapshot(&t), work::NT);
    assert!(enters_loop(snapshot(&t)));
    assert!(!has_work(snapshot(&t)), "standing native hook is not a repeat reason");
    t.set_nt_personality(false);
    assert_eq!(snapshot(&t), 0);
}

#[test]
fn blocked_signal_is_not_work() {
    // `signal_pending()` is `pending & ~blocked`: a masked signal must not
    // spin the loop, or every `sigprocmask`-holding task burns the CPU on
    // every tick.
    let s = bit(Signum::Sigusr1);
    assert!(!signal_pending(s, s));
    assert!(signal_pending(s, 0));
}

#[test]
fn sigkill_is_work_even_when_blocked() {
    // signal(7): SIGKILL/SIGSTOP bypass the mask. This is the W9 case — a
    // spinning task that blocked everything must still die.
    let k = bit(Signum::Sigkill);
    assert!(signal_pending(k, !0), "SIGKILL must be deliverable through a full mask");
    assert!(signal_pending(bit(Signum::Sigstop), !0));
}

#[test]
fn alarm_posted_by_the_tick_is_work_on_the_next_return() {
    // The `alarm(2)` half of W9: the tick posts SIGALRM into `sigpending`
    // while the task is spinning in user mode, and the IRQ return must see it.
    let w = work::SIGPENDING;
    assert!(runs_on_return(true, w));
}

#[test]
fn loop_continues_while_work_remains_and_stops_when_it_clears() {
    // Linux re-reads the flags at the bottom of each pass with interrupts
    // disabled; a single check would return to user with the second item
    // still owed.
    let mut w = work::NEED_RESCHED | work::SIGPENDING;
    assert_eq!(work::MASK_LOOP, work::MASK & !(work::RSEQ | work::NT));
    let mut passes = 0;
    assert!(should_continue(w, passes));
    w &= !work::NEED_RESCHED; passes += 1;
    assert!(should_continue(w, passes), "signal still owed after the reschedule");
    w &= !work::SIGPENDING; passes += 1;
    assert!(!should_continue(w, passes));
}

#[test]
fn pass_bound_stops_a_self_feeding_work_bit() {
    // A producer nothing consumes would otherwise hard-hang with interrupts
    // enabled; the bound turns it into a bounded complaint.
    assert!(should_continue(work::MASK, MAX_PASSES - 1));
    assert!(!should_continue(work::MASK, MAX_PASSES));
}

#[test]
fn pass_order_matches_linux() {
    // `__exit_to_user_mode_loop`: schedule, then signals, then resume work,
    // then the rseq restart check.
    assert_eq!(pass_order(),
               [work::NEED_RESCHED, work::NOTIFY_SIGNAL, work::FREEZE, work::SIGPENDING,
                work::NOTIFY_RESUME, work::RSEQ]);
    // Every ordered item is in the mask and the mask holds nothing else.
    let ored = pass_order().iter().fold(0, |a, b| a | b);
    assert_eq!(ored, work::MASK & !work::NT);
}
