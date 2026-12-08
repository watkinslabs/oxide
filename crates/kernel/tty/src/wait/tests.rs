//! A blocked tty reader is an interruptible sleeper: a pending SIGHUP (the
//! shutdown broadcast to a shell parked in `read`) ends the wait, and the read
//! reports `-ERESTARTSYS` so the delivery tail decides restart versus EINTR.

use super::READ_WAIT;
use crate::ReadOutcome;
use core::sync::atomic::Ordering;
use sched::signum::Signum;
use sched::{signal_pending_state, SaHandler, SchedClass, Task};

const HANDLER: u64 = 0x5555_1000;

fn shell() -> Task { Task::new(0x7801, "sh", SchedClass::Normal { weight: 1024 }) }

#[test]
fn caught_sighup_ends_a_tty_read_wait() {
    let t = shell();
    t.rt_sigaction(Signum::Sighup as usize, Some(SaHandler { handler: HANDLER, flags: 0, restorer: 0, mask: 0 })).unwrap();
    t.sigpending.fetch_or(Signum::Sighup.bit(), Ordering::Release);
    assert!(signal_pending_state(&t, READ_WAIT));
}

#[test]
fn sigstop_and_sigkill_end_a_tty_read_wait() {
    for s in [Signum::Sigstop, Signum::Sigkill] {
        let t = shell();
        t.sigpending.fetch_or(s.bit(), Ordering::Release);
        assert!(signal_pending_state(&t, READ_WAIT), "{s:?}");
    }
}

#[test]
fn blocked_sighup_leaves_the_reader_parked() {
    let t = shell();
    t.sigmask.store(Signum::Sighup.bit(), Ordering::Release);
    t.sigpending.fetch_or(Signum::Sighup.bit(), Ordering::Release);
    assert!(!signal_pending_state(&t, READ_WAIT));
}

#[test]
fn interrupted_read_is_erestartsys() {
    assert_eq!(ReadOutcome::Interrupted.into_read_result(), Err(vfs::VfsError::Erestartsys));
    assert_eq!(ReadOutcome::Eof.into_read_result(), Ok(0));
    assert_eq!(ReadOutcome::Bytes(3).into_read_result(), Ok(3));
}
