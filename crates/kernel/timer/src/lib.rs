#![no_std]
//! Software periodic-timer registry — the timer-wheel analog to Linux's
//! timer subsystem. Subsystems register their OWN periodic work
//! (net tcp-retransmit, sched cfs-bandwidth/load-balance, neighbor GC,
//! …) via `register_periodic`; a single generic driver (a process-context
//! kthread, spawned by the kernel) calls `run_due` and fires the elapsed
//! ones. No subsystem work is hardcoded here — this crate only owns the
//! mechanism, the callers own the timers (docs/53 kernel=glue).
extern crate alloc;

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

#[path = "dispatch.rs"]
mod dispatch;
mod locking;
use locking::OneShotLock;
use sync::{Spinlock, Timer as TimerLock};

/// Periodic callback. Receives the current monotonic time (ns).
pub type TimerFn = fn(u64);
pub type OneShotFn = fn(usize);
pub type OwnedOneShotFn = fn(usize, TimerId);
pub type OwnedOneShotDropFn = fn(usize);

/// Opaque id for a registered periodic timer.
#[derive(Copy, Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct TimerId(u64);

impl TimerId {
    /// Rebuild a timer id from a stored raw value. `0` is never a valid id.
    /// # C: O(1)
    pub const fn from_raw(raw: u64) -> Option<Self> {
        if raw == 0 { None } else { Some(Self(raw)) }
    }

    /// Raw non-zero id suitable for atomic storage by the timer owner.
    /// # C: O(1)
    pub const fn raw(self) -> u64 { self.0 }
}

struct Entry { id: TimerId, interval_ns: u64, last_ns: u64, f: TimerFn }
struct OneShot {
    id: TimerId,
    deadline_ns: u64,
    arg: usize,
    f: Option<OneShotFn>,
    owned_f: Option<OwnedOneShotFn>,
    owned_drop: Option<OwnedOneShotDropFn>,
}

struct OneShotNode {
    timer: OneShot,
    next: Option<Box<OneShotNode>>,
}

struct OneShotRegistry { head: Option<Box<OneShotNode>> }

impl OneShotRegistry {
    const fn new() -> Self { Self { head: None } }
}

static TIMERS: Spinlock<Vec<Entry>, TimerLock> = Spinlock::new(Vec::new());
/// Active one-shots owned by preallocated nodes. The timer lock only links or
/// unlinks a node; node allocation and destruction stay outside the IRQ-masking
/// critical section, matching Linux's preallocated timer-list ownership.
static ONESHOTS: OneShotLock<OneShotRegistry> = OneShotLock::new(OneShotRegistry::new());
static NEXT_ID: AtomicU64 = AtomicU64::new(1);
/// Bound on retained straggler cancelled-ids (ids monotonic, never reused, so
/// dropping an old straggler can never mis-skip a future one-shot).
const CANCELLED_CAP: usize = 1024;
/// B1347: ids cancelled AFTER `run_due` already drained them out of `ONESHOTS`
/// but BEFORE it fired them (the drain-then-fire-without-lock window). A cancel
/// in that window makes `unregister_oneshot` return false — the drained callback
/// would still fire `f(arg)` on an `arg` the owner is now free to release, a
/// stale-pointer write. `run_due` consults this set right before each fire and
/// SKIPS a cancelled one-shot, so the freed-object write never happens.
struct CancelledOneshots { ids: [u64; CANCELLED_CAP], len: usize }
static CANCELLED_ONESHOTS: OneShotLock<CancelledOneshots> =
    OneShotLock::new(CancelledOneshots { ids: [0; CANCELLED_CAP], len: 0 });
/// The timer worker deliberately drains in bounded batches.  Keep the batch
/// on its stack so the timer spinlocks are never held across an allocator
/// call.  This is the same ownership boundary as Linux's preallocated
/// `timer_list`/`hrtimer` nodes: the wheel lock protects the tree, while
/// callback staging belongs outside that critical section.
const DISPATCH_BATCH: usize = 32;

/// Register a periodic callback fired roughly every `interval_ns` from the
/// timer driver's process context (safe to take runqueue/subsystem locks).
/// The returned id belongs to the caller and must be unregistered by drivers
/// whose lifetime is tied to a removable device.
/// # C: O(1) amortized
pub fn register_periodic(interval_ns: u64, f: TimerFn) -> TimerId {
    let raw = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let id = TimerId(if raw == 0 { NEXT_ID.fetch_add(1, Ordering::Relaxed) } else { raw });
    TIMERS.lock().push(Entry { id, interval_ns, last_ns: 0, f });
    id
}

/// Unregister a periodic timer previously returned by `register_periodic`.
/// Returns true if the timer was still registered.
/// # C: O(N registered)
pub fn unregister_periodic(id: TimerId) -> bool {
    let mut g = TIMERS.lock();
    let before = g.len();
    g.retain(|entry| entry.id != id);
    g.len() != before
}

/// Register a one-shot callback fired from the timer driver's process context
/// when `now_ns >= deadline_ns`.
/// # C: O(1) allocation + O(1) link
pub fn register_oneshot(deadline_ns: u64, arg: usize, f: OneShotFn) -> TimerId {
    let id = next_id();
    // Allocate the timer node before taking the IRQ-masking timer lock. Linux
    // timer nodes are preallocated by their owners; allocating a BTreeMap node
    // under this lock let reclaim/descheduling leave ktimers spinning forever.
    let node = Box::new(OneShotNode { timer: OneShot {
        id, deadline_ns, arg, f: Some(f), owned_f: None, owned_drop: None,
    }, next: None });
    insert_oneshot(node);
    id
}

/// Register a one-shot whose opaque argument is owned by the timer. `drop_arg`
/// runs exactly once when the timer fires or is cancelled, including a cancel
/// racing the drain-to-fire window. This is the safe form for callbacks that
/// retain an `Arc` or boxed context beyond their caller's lifetime.
/// # C: O(1) allocation + O(1) link
pub fn register_oneshot_owned(deadline_ns: u64, arg: usize, f: OwnedOneShotFn,
                              drop_arg: OwnedOneShotDropFn) -> TimerId {
    let id = next_id();
    let node = Box::new(OneShotNode { timer: OneShot {
        id, deadline_ns, arg, f: None, owned_f: Some(f), owned_drop: Some(drop_arg),
    }, next: None });
    insert_oneshot(node);
    id
}

/// Unregister a one-shot timer previously returned by `register_oneshot`.
/// Returns true if the timer was still registered.
/// # C: O(N)
pub fn unregister_oneshot(id: TimerId) -> bool {
    let removed = {
        let mut g = ONESHOTS.lock();
        let mut link = &mut g.head;
        let mut removed: Option<Box<OneShotNode>> = None;
        while let Some(node) = link.as_ref() {
            if node.timer.id == id {
                let mut node = link.take().expect("one-shot link disappeared");
                *link = node.next.take();
                removed = Some(node);
                break;
            }
            link = &mut link.as_mut().expect("one-shot link disappeared").next;
        }
        removed
    };
    let was_pending = removed.is_some();
    if let Some(node) = removed {
        dispatch::drop_oneshot_arg(&node.timer);
        // Dropping the node (and its allocation) is deliberately outside the
        // timer spinlock.
    }
    if !was_pending {
        // B1347: not in ONESHOTS ⇒ either already fired (harmless: arg was live
        // during that fire) or drained-in-flight by run_due (about to fire on an
        // arg the caller is releasing — mark it so run_due skips the stale fire).
        let mut c = CANCELLED_ONESHOTS.lock();
        if c.len == CANCELLED_CAP {
            c.ids.copy_within(1..CANCELLED_CAP, 0);
            c.len -= 1;
        }
        let pos = c.len;
        c.ids[pos] = id.0;
        c.len += 1;
    }
    was_pending
}

/// Where `run_due` is right now, for the lockup watchdog. `ktimers` wedging
/// inside a callback is invisible in a task dump -- the dump names the KTHREAD,
/// which is always `ktimers`, never the callback that actually hung. These two
/// words are the difference between "ktimers is stuck" and "ktimers is stuck in
/// THIS function", and they cost two relaxed stores per fired timer.
pub const PHASE_IDLE: usize = 0;
pub const PHASE_SCAN_PERIODIC: usize = 1;
pub const PHASE_SCAN_ONESHOT: usize = 2;
pub const PHASE_FIRE_PERIODIC: usize = 3;
pub const PHASE_FIRE_ONESHOT: usize = 4;
static RUN_PHASE: AtomicUsize = AtomicUsize::new(PHASE_IDLE);
/// Address of the callback currently executing, 0 when none. Resolve with
/// `addr2line` against the booted kernel ELF to name it.
static RUN_FN: AtomicUsize = AtomicUsize::new(0);

pub use dispatch::{next_deadline_ns, run_due, run_due_budgeted, run_state};

fn next_id() -> TimerId {
    let raw = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    TimerId(if raw == 0 { NEXT_ID.fetch_add(1, Ordering::Relaxed) } else { raw })
}

/// Keep one-shots in expiry order, matching the timerqueue ordering used by
/// high-resolution timers. Equal deadlines use the monotonically increasing
/// id as a stable tie-breaker, so the queue head is always the next timer.
/// # C: O(N armed)
fn insert_oneshot(node: Box<OneShotNode>) {
    let mut g = ONESHOTS.lock();
    let key = (node.timer.deadline_ns, node.timer.id.raw());
    let mut link = &mut g.head;
    while let Some(current) = link.as_ref() {
        let current_key = (current.timer.deadline_ns, current.timer.id.raw());
        if key < current_key { break; }
        link = &mut link.as_mut().expect("one-shot link disappeared").next;
    }
    let mut node = node;
    node.next = link.take();
    *link = Some(node);
}

#[cfg(test)]
extern crate std;

#[cfg(test)]
mod tests {
    pub(super) mod locking;
    use super::*;
    use core::sync::atomic::{AtomicU64, Ordering};

    // ONE timer wheel. `TIMERS`, `ONESHOTS`, `CANCELLED_ONESHOTS`, `NEXT_ID`
    // and the A/B fire counters are process-global — a kernel has one wheel —
    // so no test can own a private copy, and `reset()` wiping the wheel is the
    // maximally destructive operation to run unserialized. Every test here
    // takes this claim, which resets the wheel on acquire. Poison is recovered:
    // one failing test reports as one failure, not a cascade.
    static WHEEL: std::sync::Mutex<()> = std::sync::Mutex::new(());

    struct WheelClaim(#[allow(dead_code)] std::sync::MutexGuard<'static, ()>);

    fn claim_wheel() -> WheelClaim {
        let g = WHEEL.lock().unwrap_or_else(|e| e.into_inner());
        reset();
        WheelClaim(g)
    }

    static A: AtomicU64 = AtomicU64::new(0);
    static B: AtomicU64 = AtomicU64::new(0);
    // B1347 regression: the id of a one-shot a periodic callback will cancel,
    // and a flag it sets if it (wrongly) fires.
    static VICTIM_ONESHOT_ID: AtomicU64 = AtomicU64::new(0);
    static VICTIM_ONESHOT_FIRED: AtomicU64 = AtomicU64::new(0);
    static OWNED_FIRED: AtomicU64 = AtomicU64::new(0);
    static OWNED_DROPPED: AtomicU64 = AtomicU64::new(0);

    fn reset() {
        TIMERS.lock().clear();
        ONESHOTS.lock().head = None;
        CANCELLED_ONESHOTS.lock().len = 0;
        NEXT_ID.store(1, Ordering::Relaxed);
        A.store(0, Ordering::Relaxed);
        B.store(0, Ordering::Relaxed);
        VICTIM_ONESHOT_ID.store(0, Ordering::Relaxed);
        VICTIM_ONESHOT_FIRED.store(0, Ordering::Relaxed);
        OWNED_FIRED.store(0, Ordering::Relaxed);
        OWNED_DROPPED.store(0, Ordering::Relaxed);
    }

    fn tick_a(now_ns: u64) { A.fetch_add(now_ns, Ordering::Relaxed); }
    fn tick_b(now_ns: u64) { B.fetch_add(now_ns, Ordering::Relaxed); }

    /// Periodic that cancels the victim one-shot — models the owner freeing the
    /// one-shot's arg between `run_due`'s drain and its fire.
    fn cancel_victim_oneshot(_now_ns: u64) {
        if let Some(id) = TimerId::from_raw(VICTIM_ONESHOT_ID.load(Ordering::Relaxed)) {
            unregister_oneshot(id);
        }
    }
    fn victim_oneshot_fire(_arg: usize) { VICTIM_ONESHOT_FIRED.store(1, Ordering::Relaxed); }
    fn owned_fire(arg: usize, id: TimerId) {
        assert_ne!(id.raw(), 0);
        OWNED_FIRED.fetch_add(arg as u64, Ordering::Relaxed);
    }
    fn owned_drop(arg: usize) { OWNED_DROPPED.fetch_add(arg as u64, Ordering::Relaxed); }

    /// B1347: a one-shot drained by `run_due` but cancelled (by a periodic
    /// callback that runs before the one-shot fire loop) MUST NOT fire — else it
    /// derefs `arg`, which the owner has released, a stale-pointer write.
    #[test]
    fn drained_then_cancelled_oneshot_does_not_fire() {
        let _wheel = claim_wheel();
        register_periodic(1, cancel_victim_oneshot);
        let victim = register_oneshot(10, 0xdead_beef, victim_oneshot_fire);
        VICTIM_ONESHOT_ID.store(victim.raw(), Ordering::Relaxed);
        // run_due drains the victim + the periodic; the periodic fires first and
        // cancels the (already-drained) victim; the fire loop must then skip it.
        run_due(10);
        assert_eq!(VICTIM_ONESHOT_FIRED.load(Ordering::Relaxed), 0,
            "a cancelled-after-drain one-shot fired — B1347 stale write");
    }

    #[test]
    fn register_returns_owned_nonzero_ids() {
        let _wheel = claim_wheel();

        let a = register_periodic(10, tick_a);
        let b = register_periodic(10, tick_b);

        assert_ne!(a.raw(), 0);
        assert_ne!(b.raw(), 0);
        assert_ne!(a, b);
        assert_eq!(TimerId::from_raw(a.raw()), Some(a));
        assert_eq!(TimerId::from_raw(0), None);
    }

    #[test]
    fn unregister_removes_only_matching_timer() {
        let _wheel = claim_wheel();

        let a = register_periodic(10, tick_a);
        let b = register_periodic(10, tick_b);

        assert!(unregister_periodic(a));
        assert!(!unregister_periodic(a));
        run_due(10);

        assert_eq!(A.load(Ordering::Relaxed), 0);
        assert_eq!(B.load(Ordering::Relaxed), 10);
        assert!(unregister_periodic(b));
    }

    #[test]
    fn unregister_stops_future_due_runs() {
        let _wheel = claim_wheel();

        let a = register_periodic(10, tick_a);
        run_due(10);
        assert_eq!(A.load(Ordering::Relaxed), 10);

        assert!(unregister_periodic(a));
        run_due(20);

        assert_eq!(A.load(Ordering::Relaxed), 10);
    }

    #[test]
    fn oneshot_fires_once_and_unregisters() {
        let _wheel = claim_wheel();

        let a = register_oneshot(10, 3, |v| { A.fetch_add(v as u64, Ordering::Relaxed); });
        let b = register_oneshot(20, 7, |v| { B.fetch_add(v as u64, Ordering::Relaxed); });
        assert!(unregister_oneshot(b));
        assert!(!unregister_oneshot(b));
        run_due(9);
        assert_eq!(A.load(Ordering::Relaxed), 0);
        run_due(10);
        run_due(30);

        assert_eq!(A.load(Ordering::Relaxed), 3);
        assert_eq!(B.load(Ordering::Relaxed), 0);
        assert!(!unregister_oneshot(a));
    }

    #[test]
    fn oneshots_keep_the_earliest_deadline_at_the_head() {
        let _wheel = claim_wheel();
        register_oneshot(30, 1, |_| {});
        register_oneshot(10, 2, |_| {});
        register_oneshot(20, 3, |_| {});

        assert_eq!(next_deadline_ns(0), Some(10));
        run_due_budgeted(10, 1);
        assert_eq!(next_deadline_ns(10), Some(20));
    }

    #[test]
    fn owned_oneshot_releases_context_after_fire_or_cancel() {
        let _wheel = claim_wheel();
        register_oneshot_owned(10, 3, owned_fire, owned_drop);
        let cancelled = register_oneshot_owned(20, 7, owned_fire, owned_drop);
        assert!(unregister_oneshot(cancelled));
        assert_eq!(OWNED_DROPPED.load(Ordering::Relaxed), 7);

        run_due(10);
        assert_eq!(OWNED_FIRED.load(Ordering::Relaxed), 3);
        assert_eq!(OWNED_DROPPED.load(Ordering::Relaxed), 10);
    }

    #[test]
    fn callback_budget_leaves_expired_work_for_the_next_dispatch() {
        let _wheel = claim_wheel();
        for _ in 0..3 { register_oneshot(10, 1, |v| { A.fetch_add(v as u64, Ordering::Relaxed); }); }

        assert!(run_due_budgeted(10, 2));
        assert_eq!(A.load(Ordering::Relaxed), 2);
        assert!(!run_due_budgeted(10, 2));
        assert_eq!(A.load(Ordering::Relaxed), 3);
    }

    #[test]
    fn unbudgeted_dispatch_drains_more_than_one_stack_batch() {
        let _wheel = claim_wheel();
        for _ in 0..(DISPATCH_BATCH + 8) {
            register_oneshot(10, 1, |v| { A.fetch_add(v as u64, Ordering::Relaxed); });
        }

        run_due(10);

        assert_eq!(A.load(Ordering::Relaxed), (DISPATCH_BATCH + 8) as u64);
    }
}
