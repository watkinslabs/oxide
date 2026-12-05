//! Waitable NT timer: expiry, period, reported state and the expiry APC.
//!
//! Every field changes under the dispatcher lock, so a wait's test and its
//! consumption see one timer state. Expiry is evaluated against the clock a
//! caller passes in: a waiter parks to the timer's next expiry, and the
//! APC's target thread collects a due APC at its next alertable point,
//! which is the only point an APC can be observed.
//!
//! `when` keeps the reference encoding: positive is an absolute system time
//! in 100 ns ticks, negative is minus a monotonic time in 100 ns ticks. It
//! is what the expiry APC receives and what a query measures from.

use alloc::sync::{Arc, Weak};
use core::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use sync::{Spinlock, TaskList as TaskListClass};

use super::dispatcher;

const DISARMED: u64 = u64::MAX;
/// Expiry value that arms no expiry (`TIMEOUT_INFINITE`).
pub const TIMEOUT_INFINITE: i64 = i64::MAX;
const NS_PER_TICK: u64 = 100;
const NS_PER_MS: u64 = 1_000_000;

/// Clock readings one timer operation is evaluated against.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct TimerClock {
    /// Monotonic nanoseconds; expiries are kept on this clock.
    pub mono_ns: u64,
    /// System time in 100 ns ticks since 1601.
    pub system_ticks: i64,
}

impl TimerClock {
    fn mono_ticks(&self) -> i64 { (self.mono_ns / NS_PER_TICK) as i64 }
}

/// Thread and routine an expiry APC is queued with.
pub struct TimerApc { pub thread: Weak<crate::Task>, pub routine: u64, pub argument: u64 }

pub struct NtTimer {
    manual_reset: bool,
    due_ns: AtomicU64,
    period_ns: AtomicU64,
    when: AtomicI64,
    /// State the set and cancel services report and a query returns.
    reported: AtomicBool,
    /// Wait readiness; an auto-reset timer's satisfied wait clears it.
    sync: AtomicBool,
    /// An expiry happened that the APC thread has not collected yet.
    apc_due: AtomicBool,
    apc_when: AtomicI64,
    apc: Spinlock<Option<TimerApc>, TaskListClass>,
    #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
    pub(in crate::nt_object) blocks: super::WaitBlocks,
}

impl NtTimer {
    pub fn new(manual_reset: bool) -> Self {
        Self { manual_reset, due_ns: AtomicU64::new(DISARMED), period_ns: AtomicU64::new(0), when: AtomicI64::new(0),
            reported: AtomicBool::new(false), sync: AtomicBool::new(false), apc_due: AtomicBool::new(false),
            apc_when: AtomicI64::new(0), apc: Spinlock::new(None),
            #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
            blocks: super::WaitBlocks::new() }
    }

    /// Whether a satisfied wait leaves the timer signaled. # C: O(1)
    pub fn is_manual_reset(&self) -> bool { self.manual_reset }

    /// Identity a queued expiry APC is owned by. # C: O(1)
    pub fn apc_owner(&self) -> u64 { self as *const Self as u64 }

    /// Arm the timer: `expire` is the service's due time (negative relative,
    /// positive absolute system time, `TIMEOUT_INFINITE` none), `period_ms`
    /// its period. A manual timer drops the period and its signal; an
    /// auto-reset timer keeps a signal not yet consumed. Returns the
    /// reported state before the call. # C: O(1)
    pub fn set(self: &Arc<Self>, expire: i64, period_ms: u32, apc: Option<TimerApc>, clock: TimerClock) -> bool {
        let previous = self.cancel();
        {
            let _g = dispatcher::lock();
            let period_ms = if self.manual_reset { self.reported.store(false, Ordering::Release); self.sync.store(false, Ordering::Release); 0 } else { period_ms };
            self.when.store(if expire <= 0 { expire.saturating_sub(clock.mono_ticks()) } else { expire.max(clock.system_ticks) }, Ordering::Release);
            self.period_ns.store(u64::from(period_ms) * NS_PER_MS, Ordering::Release);
            self.due_ns.store(due_ns(expire, clock), Ordering::Release);
        }
        if let Some(apc) = apc {
            let thread = apc.thread.upgrade();
            *self.apc.lock() = Some(apc);
            if let Some(thread) = thread { thread.nt_apc_queue.add_timer(Arc::downgrade(self)); }
        }
        self.wake();
        previous
    }

    /// Disarm the timer and drop its APC, including one queued and not yet
    /// run; the signal itself stays. Returns the reported state. # C: O(1)
    pub fn cancel(&self) -> bool {
        let reported = {
            let _g = dispatcher::lock();
            self.due_ns.store(DISARMED, Ordering::Release);
            self.apc_due.store(false, Ordering::Release);
            self.reported.load(Ordering::Acquire)
        };
        let apc = self.apc.lock().take();
        if let Some(thread) = apc.and_then(|apc| apc.thread.upgrade()) { thread.nt_apc_queue.remove_timer(self.apc_owner()); }
        self.wake();
        reported
    }

    fn wake(&self) {
        #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
        self.blocks.wake();
    }

    /// Next armed expiry on the monotonic clock. # C: O(1)
    pub fn deadline(&self) -> Option<u64> { match self.due_ns.load(Ordering::Acquire) { DISARMED => None, due => Some(due) } }

    /// Next expiry that queues an APC. # C: O(1)
    pub fn apc_deadline(&self) -> Option<u64> { if self.apc.lock().is_some() { self.deadline() } else { None } }

    /// The `when` value a query measures remaining time from. # C: O(1)
    pub fn when(&self) -> i64 { self.when.load(Ordering::Acquire) }

    /// State a query reports at `now_ns`. # C: O(1)
    pub fn reported_at(&self, now_ns: u64) -> bool {
        let _g = dispatcher::lock();
        self.expire_locked(now_ns);
        self.reported.load(Ordering::Acquire)
    }

    /// Apply every expiry due by `now_ns`: one signal however many periods
    /// passed, the APC carrying the last expiry's `when`, and the next
    /// expiry one period after the last. # C: O(1)
    fn expire_locked(&self, now_ns: u64) {
        let due = self.due_ns.load(Ordering::Acquire);
        if due == DISARMED || now_ns < due { return; }
        let period = self.period_ns.load(Ordering::Acquire);
        let count = if period == 0 { 1 } else { (now_ns - due) / period + 1 };
        let last = due.saturating_add((count - 1).saturating_mul(period));
        let last_when = if count == 1 { self.when.load(Ordering::Acquire) } else { -((last / NS_PER_TICK) as i64) };
        self.apc_when.store(last_when, Ordering::Release);
        self.apc_due.store(true, Ordering::Release);
        if period == 0 { self.due_ns.store(DISARMED, Ordering::Release); }
        else {
            let next = last.saturating_add(period);
            self.due_ns.store(next, Ordering::Release);
            self.when.store(-((next / NS_PER_TICK) as i64), Ordering::Release);
        }
        self.reported.store(true, Ordering::Release);
        self.sync.store(true, Ordering::Release);
    }

    pub(super) fn is_signaled_locked(&self, now_ns: u64) -> bool {
        if now_ns != 0 { self.expire_locked(now_ns); }
        self.sync.load(Ordering::Acquire)
    }

    pub(super) fn try_wait_at_locked(&self, now_ns: u64) -> bool {
        if !self.is_signaled_locked(now_ns) { return false; }
        if !self.manual_reset { self.sync.store(false, Ordering::Release); }
        true
    }

    /// Collect the APC of an expiry due by `now_ns`: routine, argument and
    /// the expiry's `when` split low/high. # C: O(1)
    pub fn take_apc(&self, now_ns: u64) -> Option<crate::nt_apc::Apc> {
        let when = {
            let _g = dispatcher::lock();
            self.expire_locked(now_ns);
            if !self.apc_due.swap(false, Ordering::AcqRel) { return None; }
            self.apc_when.load(Ordering::Acquire)
        };
        let apc = self.apc.lock();
        let apc = apc.as_ref()?;
        Some(crate::nt_apc::Apc { routine: apc.routine, argument1: apc.argument, argument2: u64::from(when as u32),
            argument3: u64::from((when >> 32) as u32), flags: 0 })
    }
}

/// Monotonic expiry of a service due time. # C: O(1)
fn due_ns(expire: i64, clock: TimerClock) -> u64 {
    if expire == TIMEOUT_INFINITE { return DISARMED; }
    if expire <= 0 { return clock.mono_ns.saturating_add(expire.unsigned_abs().saturating_mul(NS_PER_TICK)); }
    clock.mono_ns.saturating_add((expire.saturating_sub(clock.system_ticks).max(0) as u64).saturating_mul(NS_PER_TICK))
}

#[cfg(test)]
#[path = "timer_tests.rs"]
mod tests;
