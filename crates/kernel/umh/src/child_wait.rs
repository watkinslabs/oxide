use alloc::sync::Arc;
use sched::{SaHandler, Signum, Task};

/// Retain waitable children while this worker owns their collection.
pub(crate) struct ChildWaitSignal {
    task: Arc<Task>,
    previous: SaHandler,
}

impl ChildWaitSignal {
    /// Accept child-exit notification before publishing a child. # C: O(1)
    pub(crate) fn new(task: Arc<Task>) -> Result<Self, ()> {
        let previous = task.sigactions_ref().get(Signum::Sigchld as u32);
        task.allow_signal(Signum::Sigchld as u32)?;
        Ok(Self { task, previous })
    }
}

impl Drop for ChildWaitSignal {
    fn drop(&mut self) {
        // Restoring SIG_IGN also retires pending child signals through the
        // action owner. A forced immutable action takes precedence.
        let _ = self.task.rt_sigaction(Signum::Sigchld as usize, Some(self.previous));
    }
}

#[cfg(test)]
#[path = "tests/child_wait.rs"]
mod tests;
