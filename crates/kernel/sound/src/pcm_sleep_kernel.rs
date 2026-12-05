//! Kernel sleep: the shared interruptible wait-event loop on one wait list.

use core::sync::atomic::{AtomicU64, Ordering};

use super::Slept;

pub(crate) struct Sleep { wq: sched::live::WaitList, gen: AtomicU64 }

impl Sleep {
    /// # C: O(1)
    pub(crate) fn new() -> Self { Self { wq: sched::live::WaitList::new(), gen: AtomicU64::new(0) } }

    /// # C: O(1)
    pub(crate) fn generation(&self) -> u64 { self.gen.load(Ordering::Acquire) }

    /// Wake every sleeper. # C: O(sleepers)
    /// # Ctx: any; takes only the wait list's own lock
    pub(crate) fn wake(&self) { self.gen.fetch_add(1, Ordering::AcqRel); self.wq.wake_all(); }

    /// Sleep until a wakeup after `seen`, a signal, or `deadline_ns` (absolute
    /// monotonic; 0 = none). # C: O(wakeups)
    /// # Ctx: process, no sound lock held
    /// # Sleeps: yes
    pub(crate) fn wait(&self, seen: u64, deadline_ns: u64) -> Slept {
        // SAFETY: called from the PCM transfer/drain syscall paths in process
        // context with no sound or driver lock held; the condition reads only
        // this Sleep's generation word, which outlives the wait via the Arc
        // the caller holds.
        let out = unsafe {
            sched::live::wait_event_interruptible_until(&self.wq, deadline_ns, timekeeper::monotonic_ns,
                || self.gen.load(Ordering::Acquire) != seen)
        };
        match out {
            sched::task::WaitOutcome::Ready => Slept::Woken,
            sched::task::WaitOutcome::TimedOut => Slept::TimedOut,
            sched::task::WaitOutcome::Interrupted => Slept::Interrupted,
        }
    }
}
