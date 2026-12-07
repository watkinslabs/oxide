//! A registry server call's waits end only for a fatal signal: an ordinary
//! handled or default-fatal-but-not-yet-SIGKILL signal leaves the caller
//! waiting for its reply, SIGKILL ends the wait.

use super::REGISTRY_CALL_WAIT;
use crate::signum::Signum;
use crate::task::{signal_pending_state, SaHandler, SchedClass, Task, WaitState};
use core::sync::atomic::Ordering;

const HANDLER: u64 = 0x5555_7430;

fn task() -> Task {
    Task::new_user(0x7431, "regcall", SchedClass::Normal { weight: 1024 }, vmm::AddressSpace::new(0).unwrap())
}

#[test]
fn a_handled_signal_does_not_end_a_registry_call_wait() {
    let t = task();
    t.rt_sigaction(Signum::Sigusr1 as usize, Some(SaHandler { handler: HANDLER, flags: 0, restorer: 0, mask: 0 })).unwrap();
    t.sigpending.fetch_or(Signum::Sigusr1.bit(), Ordering::Release);
    assert!(signal_pending_state(&t, WaitState::Interruptible), "control: the same signal ends an interruptible wait");
    assert!(!signal_pending_state(&t, REGISTRY_CALL_WAIT));
}

#[test]
fn a_freezer_or_notify_wake_does_not_end_a_registry_call_wait() {
    let t = task();
    t.set_worker_notify();
    assert!(signal_pending_state(&t, WaitState::Interruptible));
    assert!(!signal_pending_state(&t, REGISTRY_CALL_WAIT));
}

#[test]
fn sigkill_ends_a_registry_call_wait() {
    let t = task();
    t.sigpending.fetch_or(Signum::Sigkill.bit(), Ordering::Release);
    assert!(signal_pending_state(&t, REGISTRY_CALL_WAIT));
}
