use super::*;
use crate::{Task, SchedClass};

fn child() -> Child {
    Child { creator: 701, generation: 1, phase: Phase::Preparing,
        stack: 0x10000, size: 0x10000, start: 0x400000, parameter: 9, system: false }
}

#[test]
fn attachment_readiness_is_not_implied_by_teb_or_native_identity() {
    let task = Task::new(702, "native-child", SchedClass::Normal { weight: 1024 });
    task.set_nt_teb(0x70000);
    let mut state = task.nt_native_thread.lock();
    assert!(!state.advance(Phase::Preparing, Phase::Ready));
    state.child = Some(child());
    assert!(!state.callbacks_ready());
    assert!(!state.advance(Phase::Ready, Phase::Published));
    assert!(!state.advance(Phase::Preparing, Phase::Running));
    assert!(state.advance(Phase::Preparing, Phase::Ready));
    assert!(!state.advance(Phase::Preparing, Phase::Ready));
    assert!(state.advance(Phase::Ready, Phase::Published));
    assert!(!state.callbacks_ready());
    assert!(state.advance(Phase::Published, Phase::Running));
    assert!(state.callbacks_ready());
    assert!(state.advance(Phase::Running, Phase::Returning));
    assert!(!state.callbacks_ready());
    assert!(state.returning());
    assert!(!state.advance(Phase::Returning, Phase::Running));
    assert_eq!(task.tid, 702);
    assert_eq!(task.nt_teb(), 0x70000);
}

#[test]
fn native_resume_and_terminal_status_remain_on_the_same_task() {
    let task = Task::new(703, "native-return", SchedClass::Normal { weight: 1024 });
    let mut state = task.nt_native_thread.lock();
    state.child = Some(child());
    assert!(state.advance(Phase::Preparing, Phase::Ready));
    assert!(state.advance(Phase::Ready, Phase::Published));
    assert!(state.advance(Phase::Published, Phase::Running));
    state.resume = Some([0x12345678; 40]);
    assert!(state.request_termination(0xc0000005));
    assert!(state.request_termination(42));
    assert!(!state.termination_ready(false));
    assert!(state.termination_ready(true));
    state.request = Some(Request { generation: 2, output: 0, start: 0, parameter: 0, published: None,
        stack_size: 0x10000, suspended: false, child: None, access: 0, system: false, bypass_freeze: false });
    assert!(!state.termination_ready(true));
    state.request = None;
    let (frame, status) = state.finish(0).unwrap();
    assert_eq!(frame[0], 0x12345678);
    assert_eq!(status, 0xc0000005);
    assert!(state.finish(0).is_none());
    assert!(state.returning());
    assert!(state.resume.is_none());
    assert!(!state.termination_ready(true));
    assert_eq!(task.tid, 703);
}

#[test]
fn terminal_status_remains_visible_until_finish_or_cleanup_across_personality_changes() {
    let task = Task::new(704, "native-pending", SchedClass::Normal { weight: 1024 });
    for status in [0, u32::MAX] {
        let native = &task.nt_native_thread;
        let mut guard = native.lock();
        assert_eq!(native.pending_termination(), None);
        assert!(!guard.request_termination(status));
        guard.child = Some(child());
        task.set_nt_personality(true);
        assert!(guard.request_termination(status));
        task.set_nt_personality(false);
        assert!(guard.request_termination(!status));
        assert_eq!(native.pending_termination(), Some(status));
        assert!(!guard.termination_ready(true));
        assert!(guard.take_exiting_child().is_some());
        assert_eq!(native.pending_termination(), None);
    }
}

/// The system-thread mark lives on the child's own attachment, from
/// preparation until its exit retires the attachment.
#[test]
fn system_thread_mark_follows_the_attachment() {
    let task = Task::new(705, "native-system", SchedClass::Normal { weight: 1024 });
    let mut state = task.nt_native_thread.lock();
    assert!(!state.system_thread());
    state.child = Some(child());
    assert!(!state.system_thread());
    state.child = Some(Child { system: true, ..child() });
    assert!(state.system_thread());
    assert!(state.take_exiting_child().is_some());
    assert!(!state.system_thread());
}

#[test]
fn a_termination_kick_breaks_the_targets_interruptible_wait() {
    let task = alloc::sync::Arc::new(Task::new(703, "native-sleeper", SchedClass::Normal { weight: 1024 }));
    assert!(!task.sleep_wake().interrupted());
    assert!(kick_termination(&task));
    assert!(task.sleep_wake().interrupted(), "a pending termination must end the sleep");
    assert_eq!(task.deliverable_signals(), 0, "no user-visible signal is queued");
}

/// Exit releases the stack the TEB's deallocation word names: the created
/// stack while the thread runs on it, a fiber's allocation after a switch to
/// that fiber, nothing when the word is cleared.
#[test]
fn exit_releases_the_stack_the_teb_names_not_the_created_one() {
    let c = child();
    assert_eq!(c.exit_stack(0x10000), ExitStack::Created { stack: 0x10000, size: 0x10000 });
    assert_eq!(c.exit_stack(0x1f000), ExitStack::Created { stack: 0x10000, size: 0x10000 });
    assert_eq!(c.exit_stack(0x7f00_0000), ExitStack::Allocation(0x7f00_0000), "a fiber's stack leaves the created one to its fiber");
    assert_eq!(c.exit_stack(0x20000), ExitStack::Allocation(0x20000), "just past the created stack");
    assert_eq!(c.exit_stack(0), ExitStack::None);
}
