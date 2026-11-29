//! Strong-reference ownership at the local scheduler switch.

use alloc::sync::Arc;
use core::sync::atomic::Ordering;
use super::{Runqueue, Task};

impl Runqueue {
    /// Read the current task. Returns a borrowed `&Task` valid for
    /// the duration of a non-preempt-enable critical section. The
    /// underlying `Arc` is owned by the runqueue; the borrow is
    /// safe under `13§2` invariant 2 (`current_task` ptr equals the
    /// task whose ctx is loaded).
    /// # SAFETY: caller is in IRQ-off / preempt-off context, OR
    /// reads only refcounted-stable fields (`tid`, `name`).
    /// # C: O(1)
    pub unsafe fn current_ref(&self) -> &Task {
        let p = self.current.load(Ordering::Acquire);
        // SAFETY: `current` is non-null after `Runqueue::new`; the
        // pointed-to Task lives until the next `schedule()` swaps
        // it out and drops the prior strong ref. The borrow's
        // lifetime is the caller's preempt-off window.
        let t = unsafe { &*p };
        t.debug_check_canary("current_ref");
        t
    }

    /// Clone the runqueue-owned current reference while preemption is disabled.
    /// # SAFETY: the caller excludes a concurrent current-task swap.
    pub unsafe fn current_arc(&self) -> Arc<Task> {
        let raw = self.current.load(Ordering::Acquire).cast_const();
        // SAFETY: current owns a strong reference until it is swapped.
        unsafe { Arc::increment_strong_count(raw); }
        // SAFETY: the increment above created the returned strong reference.
        unsafe { Arc::from_raw(raw) }
    }

    /// Atomically swap `current` to `next`, returning the prior
    /// `Arc<Task>`. The caller is `schedule()` and is responsible
    /// for ensuring the prior task is still reachable (e.g. via
    /// the runqueue's class lists for runnable, or via the
    /// per-task `tasks` registry for sleeping).
    /// # SAFETY: caller holds the runqueue invariant for this CPU.
    /// # C: O(1)
    pub unsafe fn swap_current(&self, next: Arc<Task>) -> Arc<Task> {
        let next_raw = Arc::into_raw(next) as *mut Task;
        let prev_raw = self.current.swap(next_raw, Ordering::AcqRel);
        #[cfg(all(target_os = "oxide-kernel", target_arch = "x86_64"))]
        // SAFETY: the local scheduler owns the switch and the incoming strong reference.
        unsafe { hal_x86_64::set_linux_current_task(next_raw.cast()); }
        // SAFETY: `prev_raw` was previously installed via
        // `Arc::into_raw`; the matching `from_raw` reclaims the
        // strong ref we conceptually held in `current`.
        let prev = unsafe { Arc::from_raw(prev_raw) };
        prev.debug_check_canary("swap_current_prev");
        // Linux `rq->nr_switches++` in `__schedule`, and the `nr_running`
        // refresh that makes the load view follow `current`: the task just
        // installed is off the class trees, so without this a CPU that is
        // flat-out running a task advertises the load of an idle one.
        self.nr_switches.fetch_add(1, Ordering::Relaxed);
        self.refresh_nr_running();
        prev
    }
}
