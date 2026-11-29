//! Monotonic user/system reports scaled to scheduler execution time.

use core::sync::atomic::Ordering;
use sync::{Spinlock, TaskList};

pub(crate) struct PreviousCpuTime(Spinlock<(u64, u64), TaskList>);

impl PreviousCpuTime {
    pub(crate) const fn new() -> Self { Self(Spinlock::new((0, 0))) }

    fn adjusted(&self, (user, system): (u64, u64), runtime: u64) -> (u64, u64) {
        let mut prev = self.0.lock_irqsave::<crate::registry::RegIrq>();
        if runtime <= prev.0.saturating_add(prev.1) { return *prev; }
        let system = if system == 0 { 0 } else if user == 0 { runtime } else {
            (u128::from(system) * u128::from(runtime) / (u128::from(user) + u128::from(system))) as u64
        };
        let system = system.clamp(prev.1, runtime - prev.0);
        *prev = (runtime - system, system);
        *prev
    }
}

impl crate::Task {
    /// User and system time adjusted to the task's accumulated execution time.
    /// # C: O(1)
    pub fn adjusted_cputime(&self) -> (u64, u64) {
        self.prev_cputime.adjusted((self.utime_ns.load(Ordering::Acquire),
            self.stime_ns.load(Ordering::Acquire)), self.sched.se.sum_exec_runtime.load(Ordering::Acquire))
    }
}

impl crate::thread_group::ThreadGroup {
    /// Adjust the sampled mix for the whole group, including exited threads.
    /// # C: O(1)
    pub fn adjusted_cputime(&self) -> (u64, u64) {
        #[cfg(target_os = "oxide-kernel")]
        if crate::live::current().is_some_and(|t| core::ptr::eq(self, t.thread_group.as_ref())) {
            super::settle_current_runtime();
        }
        self.prev_cputime.adjusted(self.cpu_sample(), self.sched_runtime_sample())
    }
}

#[cfg(test)]
#[path = "tests/adjusted.rs"]
mod tests;
