//! Outgoing-task disposition for one scheduling round: Linux `__schedule`'s
//! `sched_mode` test in front of `try_to_block_task`.

use crate::TaskState;

/// How a round entered the scheduler (Linux `SM_NONE` / `SM_PREEMPT`).
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum SchedMode {
    /// The task called `schedule()` itself: a non-running state blocks it.
    Voluntary,
    /// Kernel preemption (IRQ return, `preempt_enable`): the task is taken
    /// off the CPU against its will, whatever state it has published.
    Preempt,
}

/// What a round does with `prev` before the pick.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum PrevDisposition {
    /// Back into the class tree; it stays canonically queued.
    Requeue,
    /// Off the runqueue until a wake places it again.
    Block,
    /// The per-CPU idle task: never queued.
    Idle,
}

/// Linux `if (!(sched_mode & SM_MASK_PREEMPT) && prev_state) try_to_block_task()`.
///
/// A preempted task stays queued in every published state. The window
/// between `set_current_state(TASK_*)` and the task's own `schedule()` is
/// where it rechecks its wait condition; blocking it there loses a wake that
/// landed before the state was published. Two states are not this task's to
/// requeue in either mode: `Waking` (a waker owns placement) and an armed wake
/// list (its owner CPU activates it).
/// # C: O(1)
pub fn prev_disposition(mode: SchedMode, state: TaskState, on_wake_list: bool, idle: bool)
    -> PrevDisposition {
    if idle { return PrevDisposition::Idle; }
    if on_wake_list || state == TaskState::Waking { return PrevDisposition::Block; }
    match (mode, state) {
        (SchedMode::Preempt, _) | (SchedMode::Voluntary, TaskState::Runnable) => PrevDisposition::Requeue,
        (SchedMode::Voluntary, _) => PrevDisposition::Block,
    }
}
