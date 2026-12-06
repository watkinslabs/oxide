use super::super::disposition::{prev_disposition, PrevDisposition as D, SchedMode as M};
use crate::TaskState as S;

/// Linux `__schedule`: a preempted task stays queued whatever it published; a
/// voluntary round blocks every non-running state.
#[test]
fn preemption_never_blocks_a_task_that_published_a_sleep() {
    for state in [S::Sleeping, S::Stopped, S::Zombie, S::Runnable] {
        assert_eq!(prev_disposition(M::Preempt, state, false, false), D::Requeue,
            "preempted {state:?} task left its runqueue");
    }
}

#[test]
fn voluntary_round_blocks_every_non_running_state() {
    assert_eq!(prev_disposition(M::Voluntary, S::Runnable, false, false), D::Requeue);
    for state in [S::Sleeping, S::Stopped, S::Zombie] {
        assert_eq!(prev_disposition(M::Voluntary, state, false, false), D::Block);
    }
}

/// A claimed wake owns placement in both modes: requeueing here would race
/// the waker's own activation.
#[test]
fn a_claimed_or_listed_wake_is_never_requeued_by_the_switching_cpu() {
    for mode in [M::Voluntary, M::Preempt] {
        assert_eq!(prev_disposition(mode, S::Waking, false, false), D::Block);
        assert_eq!(prev_disposition(mode, S::Runnable, true, false), D::Block);
        assert_eq!(prev_disposition(mode, S::Sleeping, true, false), D::Block);
    }
}

#[test]
fn the_idle_task_is_never_queued() {
    for mode in [M::Voluntary, M::Preempt] {
        assert_eq!(prev_disposition(mode, S::Runnable, false, true), D::Idle);
    }
}
