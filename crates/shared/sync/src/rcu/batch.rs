//! Callback-invocation throttle for one RCU core pass (`06§3.5`). Invocation
//! runs in RCU softirq context: a pass must yield the CPU to other softirq
//! vectors and to a waiting task, and hands the remainder to the next raise
//! (IRQ-tail restart or `ksoftirqd`).

use core::sync::atomic::{AtomicUsize, Ordering};

/// Callbacks one pass always invokes before it may stop.
pub const BLIMIT: usize = 10;
/// Pass limit while a callback flood is being worked down.
pub const MAX_BLIMIT: usize = 10_000;
/// Queue growth since the last flood check that switches to [`MAX_BLIMIT`].
pub const QHIMARK: usize = 10_000;
/// Remaining queue length at which a flood pass limit reverts to [`BLIMIT`].
pub const QLOWMARK: usize = 100;
/// A pass invokes at least `ready >> DIVISOR` callbacks.
pub const DIVISOR: u32 = 7;
/// Wall-clock ceiling of one pass whose limit exceeds [`TIME_CHECK_BL`].
pub const RESCHED_NS: u64 = 3_000_000;
/// Limits above this also bound the pass by [`RESCHED_NS`].
pub const TIME_CHECK_BL: usize = 100;
/// The clock is read once per this many invoked callbacks.
pub const TIME_CHECK_STRIDE: usize = 32;

/// Scheduler state a pass consults. Supplied by the softirq handler; `sync`
/// sits below the scheduler.
pub trait CoreEnv {
    /// A reschedule is pending on this CPU.
    fn need_resched(&self) -> bool;
    /// The interrupted (or running) task is this CPU's idle task.
    fn idle(&self) -> bool;
    /// Monotonic nanoseconds.
    fn now_ns(&self) -> u64;
}

/// Environment for a caller that owns the CPU outright (hosted tests and the
/// pre-softirq bootstrap): never asked to yield, no clock.
pub struct Unthrottled;

impl CoreEnv for Unthrottled {
    fn need_resched(&self) -> bool { false }
    fn idle(&self) -> bool { true }
    fn now_ns(&self) -> u64 { 0 }
}

static LIMIT: AtomicUsize = AtomicUsize::new(BLIMIT);
static QLEN_LAST_CHECK: AtomicUsize = AtomicUsize::new(0);

/// One pass's stop rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Batch {
    /// Callbacks invoked before yielding is considered.
    pub bl: usize,
    /// Clock deadline; `None` = count-bounded only.
    pub tlimit: Option<u64>,
}

impl Batch {
    /// Pass over `ready` elapsed callbacks with current limit `limit`. # C: O(1)
    pub fn new(limit: usize, ready: usize, now: u64) -> Self {
        let bl = limit.max(ready >> DIVISOR);
        Self { bl, tlimit: (bl > TIME_CHECK_BL).then(|| now.saturating_add(RESCHED_NS)) }
    }

    /// Stop after `count` invoked callbacks? Past the limit a pass yields only
    /// when the CPU has something else to do; the clock bounds a large pass.
    /// # C: O(1)
    pub fn stop<E: CoreEnv>(&self, count: usize, env: &E) -> bool {
        if count >= self.bl && (env.need_resched() || !env.idle()) { return true; }
        match self.tlimit {
            Some(t) => count % TIME_CHECK_STRIDE == 0 && env.now_ns() >= t,
            None => false,
        }
    }
}

/// Current per-pass limit. # C: O(1)
pub fn limit() -> usize { LIMIT.load(Ordering::Acquire) }

/// Enqueue-side flood check: `queued` outstanding callbacks. # C: O(1)
pub(super) fn note_enqueue(queued: usize) {
    let last = QLEN_LAST_CHECK.load(Ordering::Relaxed);
    if queued > last.saturating_add(QHIMARK) {
        LIMIT.store(MAX_BLIMIT, Ordering::Release);
        QLEN_LAST_CHECK.store(queued, Ordering::Relaxed);
    }
}

/// Pass-end bookkeeping with `queued` callbacks still outstanding. # C: O(1)
pub(super) fn note_pass_end(queued: usize) {
    if LIMIT.load(Ordering::Acquire) >= MAX_BLIMIT && queued <= QLOWMARK {
        LIMIT.store(BLIMIT, Ordering::Release);
    }
    let last = QLEN_LAST_CHECK.load(Ordering::Relaxed);
    if queued == 0 { QLEN_LAST_CHECK.store(0, Ordering::Relaxed); }
    else if queued < last.saturating_sub(QHIMARK) { QLEN_LAST_CHECK.store(queued, Ordering::Relaxed); }
}

/// Hosted-test reset. # C: O(1)
#[cfg(any(test, feature = "hosted"))]
pub(super) fn reset() {
    LIMIT.store(BLIMIT, Ordering::Release);
    QLEN_LAST_CHECK.store(0, Ordering::Relaxed);
}
