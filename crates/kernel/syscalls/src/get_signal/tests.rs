//! `get_signal` loop contract: a stop or an ignored signal is consumed inside
//! the loop, and the signal that ends it is taken against the same interrupted
//! syscall.

use super::*;
use sched::signum::Signum;
use std::collections::VecDeque;
use std::vec;
use std::vec::Vec;

const HANDLER: u64 = 0x40_1000;

fn sig(s: Signum) -> u32 { s as u32 }

/// Drive `run` over a queue; `during_stop` is what a stop lets other senders post.
fn drive(queue: Vec<(u32, u64)>, during_stop: Vec<(u32, u64)>) -> (Option<(u32, u64)>, u32) {
    let q = core::cell::RefCell::new(queue.into_iter().collect::<VecDeque<_>>());
    let mut later = Some(during_stop);
    let mut stops = 0;
    let out = run(|| q.borrow_mut().pop_front().map(Some), |p| step(p.0, p.1),
                  |_| { stops += 1; if let Some(l) = later.take() { q.borrow_mut().extend(l); } });
    (out, stops)
}

#[test]
fn sighup_posted_during_a_stop_is_delivered_in_the_same_pass() {
    // systemd-shutdown: kill(-1, SIGSTOP); SIGHUP; kill(-1, SIGCONT).
    let (out, stops) = drive(vec![(sig(Signum::Sigstop), SIG_DFL)],
                             vec![(sig(Signum::Sighup), HANDLER), (sig(Signum::Sigcont), SIG_DFL)]);
    assert_eq!(stops, 1);
    assert_eq!(out, Some((sig(Signum::Sighup), HANDLER)));
}

#[test]
fn default_sighup_after_a_stop_is_the_fatal_delivery() {
    let (out, _) = drive(vec![(sig(Signum::Sigstop), SIG_DFL)], vec![(sig(Signum::Sighup), SIG_DFL)]);
    assert_eq!(out, Some((sig(Signum::Sighup), SIG_DFL)));
}

#[test]
fn ignored_signals_are_consumed_and_the_next_one_taken() {
    let (out, stops) = drive(vec![(sig(Signum::Sigchld), SIG_DFL), (sig(Signum::Sigterm), SIG_IGN),
                                  (sig(Signum::Sigcont), SIG_DFL), (sig(Signum::Sigusr1), HANDLER)], vec![]);
    assert_eq!(stops, 0);
    assert_eq!(out, Some((sig(Signum::Sigusr1), HANDLER)));
}

#[test]
fn drained_set_returns_none_for_the_no_handler_restart() {
    let (out, stops) = drive(vec![(sig(Signum::Sigstop), SIG_DFL)], vec![(sig(Signum::Sigcont), SIG_DFL)]);
    assert_eq!((out, stops), (None, 1));
}

#[test]
fn tracer_cancelled_signal_continues_the_loop() {
    let mut seq: VecDeque<Dequeued<(u32, u64)>> = VecDeque::from([Some(None), Some(Some((sig(Signum::Sigint), HANDLER)))]);
    let out = run(|| seq.pop_front().unwrap_or(None), |p| step(p.0, p.1), |_| {});
    assert_eq!(out, Some((sig(Signum::Sigint), HANDLER)));
}

#[test]
fn step_table() {
    assert_eq!(step(sig(Signum::Sigstop), HANDLER), Step::Stop);
    for s in [Signum::Sigtstp, Signum::Sigttin, Signum::Sigttou] {
        assert_eq!(step(sig(s), SIG_DFL), Step::Stop);
        assert_eq!(step(sig(s), HANDLER), Step::Deliver);
        assert_eq!(step(sig(s), SIG_IGN), Step::Skip);
    }
    for s in [Signum::Sigcont, Signum::Sigchld, Signum::Sigurg, Signum::Sigwinch] {
        assert_eq!(step(sig(s), SIG_DFL), Step::Skip);
    }
    for s in [Signum::Sighup, Signum::Sigterm, Signum::Sigkill, Signum::Sigsegv] {
        assert_eq!(step(sig(s), SIG_DFL), Step::Deliver);
    }
}
