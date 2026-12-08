// `complete_signal`'s group-fatal arm through the one enqueue path: a signal
// whose delivery would kill the group without a core dump posts SIGKILL to
// every thread at send time, so `signal_pending_state(Killable)` — the test a
// killable wait re-checks after every wake — ends the wait. A handled, ignored
// or blocked signal, a core-dumping one, a tracee and a pid-namespace init
// keep sleeping.

extern crate alloc;

use alloc::sync::Arc;
use core::sync::atomic::Ordering;

use super::common::{registry_test_lock, HostedGuard};
use crate::live::runqueue::{self, Runqueue};
use crate::live::send;
use crate::sigsend::{self, SigSource, SigTarget, SIG_DFL, SIG_IGN};
use crate::signum::{self, Signum};
use crate::task::{SaHandler, SchedClass, Task};
use crate::{signal_pending_state, TaskState, WaitState};

const SIGTERM: u32 = Signum::Sigterm as u32;
const SIGQUIT: u32 = Signum::Sigquit as u32;
const SIGKILL: u32 = Signum::Sigkill as u32;
const HANDLER: u64 = 0x4000;
const INIT_VPID: u32 = 1;

fn user() -> SigSource { SigSource::User { pid: 4242, uid: 0 } }

/// The hosted scheduler and registry a wake needs, torn down on drop.
struct Fixture(#[allow(dead_code)] HostedGuard);

impl Fixture {
    fn new() -> Self {
        let g = registry_test_lock();
        let idle = Arc::new(Task::new(0x79ff, "idle", SchedClass::Idle));
        // SAFETY: registry_test_lock serialises the global runqueue install.
        unsafe { runqueue::install_global(Runqueue::new(0, idle)); }
        Self(g)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        // SAFETY: the guard this fixture holds still serialises the teardown.
        unsafe { runqueue::uninstall_global(); }
        crate::registry::clear_for_tests();
    }
}

fn publish(t: Task, vtgid: u32) -> Arc<Task> {
    let t = Arc::new(t);
    t.security.vtgid.store(vtgid, Ordering::Release);
    t.cpu.store(0, Ordering::Release);
    crate::registry::insert(&t);
    // Parked in a killable wait, as `wait_event(.., Killable, ..)` leaves it.
    t.set_sleep_state(WaitState::Killable);
    t
}

/// A published leader plus one published sibling sharing its group and
/// sighand, as `clone(CLONE_THREAD)` builds them, both in a killable wait.
fn group(leader_tid: u32, vtgid: u32) -> (Arc<Task>, Arc<Task>) {
    let leader = Task::new_user(leader_tid, "fatal", SchedClass::Normal { weight: 1024 },
        vmm::AddressSpace::new(0).unwrap());
    let leader = publish(leader, vtgid);
    let mut worker = Task::new_user(leader_tid + 1, "fatal-worker", SchedClass::Normal { weight: 1024 },
        vmm::AddressSpace::new(0).unwrap());
    worker.join_thread_group(Arc::clone(&leader.thread_group));
    // SAFETY: the worker is unpublished and exclusively owned here; a thread
    // of the group necessarily shares the leader's sighand.
    unsafe { worker.replace_sigactions(leader.sigactions_arc()); }
    worker.tgid.store(leader_tid, Ordering::Release);
    (leader, publish(worker, vtgid))
}

fn asleep(t: &Task) -> bool { t.state() == TaskState::Sleeping }

fn install(t: &Task, sig: u32, handler: u64) {
    let _ = t.sigactions_ref().set_action(sig as usize,
        Some(SaHandler { handler, flags: 0, restorer: 0, mask: 0 }));
}

fn killable(t: &Task) -> bool { signal_pending_state(t, WaitState::Killable) }

#[test]
fn a_handler_less_sigterm_ends_every_threads_killable_wait() {
    let _f = Fixture::new();
    let (leader, worker) = group(0x7a00, 0x7a00);
    assert!(!killable(&leader) && !killable(&worker));
    send::send_signal(&leader, SIGTERM, user(), SigTarget::Process).unwrap();
    assert!(killable(&leader) && !asleep(&leader), "the thread complete_signal picked");
    assert!(killable(&worker) && !asleep(&worker), "and every other thread of the group");
    assert_eq!(leader.thread_group.group_exit_status(), Some(signum::killed_status(SIGTERM)),
               "the group reports SIGTERM, not the SIGKILL that carries it out");
}

#[test]
fn a_thread_directed_fatal_signal_takes_the_group_down_too() {
    let _f = Fixture::new();
    let (leader, worker) = group(0x7a10, 0x7a10);
    send::send_signal(&worker, SIGTERM, user(), SigTarget::Thread).unwrap();
    assert!(killable(&leader) && killable(&worker));
    assert!(!asleep(&leader) && !asleep(&worker));
}

#[test]
fn a_handled_sigterm_leaves_a_killable_wait_asleep() {
    let _f = Fixture::new();
    let (leader, worker) = group(0x7a20, 0x7a20);
    install(&leader, SIGTERM, HANDLER);
    send::send_signal(&leader, SIGTERM, user(), SigTarget::Process).unwrap();
    assert!(!killable(&leader) && !killable(&worker));
    assert!(asleep(&leader) && asleep(&worker));
    assert!(signal_pending_state(&leader, WaitState::Interruptible), "it still ends an interruptible wait");
    assert_eq!(leader.thread_group.group_exit_status(), None);
}

#[test]
fn an_ignored_sigterm_leaves_a_killable_wait_asleep() {
    let _f = Fixture::new();
    let (leader, worker) = group(0x7a30, 0x7a30);
    install(&leader, SIGTERM, SIG_IGN);
    send::send_signal(&leader, SIGTERM, user(), SigTarget::Process).unwrap();
    assert!(!killable(&leader) && !killable(&worker));
    assert!(asleep(&leader) && asleep(&worker));
    assert_eq!(leader.thread_group.group_exit_status(), None);
}

#[test]
fn init_is_exempt_from_the_promotion() {
    let _f = Fixture::new();
    let (leader, worker) = group(0x7a40, INIT_VPID);
    send::send_signal(&leader, SIGTERM, user(), SigTarget::Process).unwrap();
    assert!(!killable(&leader) && !killable(&worker));
    assert!(asleep(&leader) && asleep(&worker));
    assert_eq!(leader.thread_group.group_exit_status(), None);
}

#[test]
fn a_signal_every_thread_blocks_promotes_nobody() {
    let _f = Fixture::new();
    let (leader, worker) = group(0x7a50, 0x7a50);
    leader.set_current_blocked(Signum::Sigterm.bit());
    worker.set_current_blocked(Signum::Sigterm.bit());
    send::send_signal(&leader, SIGTERM, user(), SigTarget::Process).unwrap();
    assert!(!killable(&leader) && !killable(&worker));
}

#[test]
fn a_tracee_and_a_core_dumping_signal_are_not_promoted() {
    let _f = Fixture::new();
    let (leader, worker) = group(0x7a60, 0x7a60);
    send::send_signal(&leader, SIGQUIT, user(), SigTarget::Process).unwrap();
    assert!(!killable(&leader) && !killable(&worker), "core dump runs in the delivering thread");
    let (tracee, _) = group(0x7a70, 0x7a70);
    tracee.traced_by.store(0x7a7f, Ordering::Release);
    send::send_signal(&tracee, SIGTERM, user(), SigTarget::Process).unwrap();
    assert!(!killable(&tracee), "the tracer sees the signal first");
}

#[test]
fn the_group_fatal_rule() {
    assert!(sigsend::group_fatal(SIG_DFL, SIGTERM, false, false));
    assert!(!sigsend::group_fatal(HANDLER, SIGTERM, false, false));
    assert!(!sigsend::group_fatal(SIG_IGN, SIGTERM, false, false));
    assert!(!sigsend::group_fatal(SIG_DFL, SIGQUIT, false, false));
    assert!(!sigsend::group_fatal(SIG_DFL, Signum::Sigchld as u32, false, false));
    assert!(!sigsend::group_fatal(SIG_DFL, Signum::Sigstop as u32, false, false));
    assert!(!sigsend::group_fatal(SIG_DFL, SIGTERM, true, false));
    assert!(!sigsend::group_fatal(SIG_DFL, SIGTERM, false, true));
    assert!(sigsend::group_fatal(SIG_DFL, SIGKILL, true, true));
    assert!(sigsend::group_fatal(SIG_DFL, signum::RT_SIGNAL_MIN, false, false));
}

#[test]
fn a_stopped_group_keeps_a_sigterm_pending_until_sigcont_but_not_a_sigkill() {
    let _f = Fixture::new();
    let (leader, worker) = group(0x7a80, 0x7a80);
    for t in [&leader, &worker] { t.set_state(TaskState::Stopped); }
    send::send_signal(&leader, SIGTERM, user(), SigTarget::Process).unwrap();
    assert!(!killable(&leader) && !killable(&worker));
    assert_eq!(leader.thread_group.group_exit_status(), None);
    send::send_signal(&leader, SIGKILL, user(), SigTarget::Process).unwrap();
    assert!(killable(&leader) && killable(&worker));
}
