// Inter-CPU TSC synchronization at CPU bring-up (`20§12.4`): `TSC_ADJUST`
// bookkeeping per CPU, and the warp test — the new CPU (target) and the
// first online CPU (source) take ordered TSC reads under one lock for a
// fixed window; any read lower than the previous one, whichever CPU took
// it, is a warp. A warp the target's `TSC_ADJUST` cannot compensate marks
// the TSC unstable. The protocol is generic over the counter read so the
// hosted tests drive it with synthetic clocks on two threads.

use core::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, AtomicU64, Ordering::*};

/// Test runs with `TSC_ADJUST` (compensation attempts) and without.
pub const RUNS_ADJUST: u32 = 3;
pub const RUNS_PLAIN: u32 = 1;
/// Warp-test window: 2 ms when a package sibling is online, else 20 ms.
pub const WINDOW_SIBLING_MS: u64 = 2;
pub const WINDOW_ALONE_MS: u64 = 20;
/// Loop bound independent of the window.
pub const MAX_LOOPS: u64 = 10_000_000;
/// Two participants: source and target.
const CPUS: u32 = 2;

/// Shared warp-test state (one test at a time: bring-up is serialized).
pub struct Warp {
    lock: AtomicBool,
    last: AtomicU64,
    max_warp: AtomicU64,
    nr_warps: AtomicU32,
    random_warps: AtomicU32,
    start: AtomicU32,
    stop: AtomicU32,
    runs: AtomicU32,
}

impl Warp {
    /// # C: O(1)
    pub const fn new() -> Warp {
        Warp { lock: AtomicBool::new(false), last: AtomicU64::new(0), max_warp: AtomicU64::new(0),
               nr_warps: AtomicU32::new(0), random_warps: AtomicU32::new(0), start: AtomicU32::new(0),
               stop: AtomicU32::new(0), runs: AtomicU32::new(0) }
    }
    fn lock(&self) { while self.lock.compare_exchange_weak(false, true, Acquire, Relaxed).is_err() { core::hint::spin_loop(); } }
    fn unlock(&self) { self.lock.store(false, Release); }
}

impl Default for Warp { fn default() -> Self { Warp::new() } }

fn spin_until(a: &AtomicU32, v: u32) { while a.load(Acquire) != v { core::hint::spin_loop(); } }

/// One side's window: ordered reads published under the lock; returns the
/// largest warp recorded by the time this side last saw one. # C: O(window)
pub fn check_warp(w: &Warp, window: u64, read: &mut dyn FnMut() -> u64) -> u64 {
    let start = read();
    let end = start.wrapping_add(window);
    let (mut cur_max, mut cur_warps) = (0u64, 0u32);
    let mut i = 0u64;
    loop {
        w.lock();
        let prev = w.last.load(Relaxed);
        let now = read();
        w.last.store(now, Relaxed);
        w.unlock();
        if i & 7 == 0 {
            if now > end || i > MAX_LOOPS { break; }
            core::hint::spin_loop();
        }
        if prev > now {
            w.lock();
            let mw = w.max_warp.load(Relaxed).max(prev - now);
            w.max_warp.store(mw, Relaxed);
            cur_max = mw;
            let nr = w.nr_warps.load(Relaxed);
            if cur_warps != nr { w.random_warps.fetch_add(1, Relaxed); }
            w.nr_warps.store(nr + 1, Relaxed);
            cur_warps = nr + 1;
            w.unlock();
        }
        i += 1;
    }
    cur_max
}

/// Failed synchronization: the largest warp, and whether warps came from
/// both CPUs (no offset can fix that).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SyncFail { pub max_warp: u64, pub random: bool }

/// Source side (first online CPU), entered from the target's call: `runs`
/// tests, retried while the target compensates. # C: O(runs × window)
pub fn source(w: &Warp, runs: u32, window: u64, read: &mut dyn FnMut() -> u64) -> Option<SyncFail> {
    w.runs.store(runs, Release);
    loop {
        spin_until(&w.start, CPUS - 1);
        w.start.fetch_add(1, AcqRel);
        check_warp(w, window, read);
        spin_until(&w.stop, CPUS - 1);
        let mut fail = None;
        if w.nr_warps.load(Acquire) == 0 {
            w.runs.store(0, Release);
        } else if w.runs.fetch_sub(1, AcqRel) == 1 || w.random_warps.load(Acquire) != 0 {
            w.runs.store(0, Release);
            fail = Some(SyncFail { max_warp: w.max_warp.load(Acquire), random: w.random_warps.load(Acquire) != 0 });
        }
        w.start.store(0, Release);
        w.random_warps.store(0, Release);
        w.nr_warps.store(0, Release);
        w.max_warp.store(0, Release);
        w.last.store(0, Release);
        w.stop.fetch_add(1, AcqRel);
        if w.runs.load(Acquire) == 0 { return fail; }
    }
}

/// Target side (the CPU coming up), after it asked the source to run.
/// Between runs it compensates: `adjust` gets the warp to add to its
/// `TSC_ADJUST` (its own warp, else the negated global one). # C: O(runs × window)
pub fn target(w: &Warp, window: u64, read: &mut dyn FnMut() -> u64, adjust: &mut dyn FnMut(i64)) {
    loop {
        w.start.fetch_add(1, AcqRel);
        spin_until(&w.start, CPUS);
        let cur = check_warp(w, window, read);
        let gbl = w.max_warp.load(Acquire);
        w.stop.fetch_add(1, AcqRel);
        spin_until(&w.stop, CPUS);
        w.stop.store(0, Release);
        if w.runs.load(Acquire) == 0 { return; }
        adjust(if cur != 0 { cur as i64 } else { -(gbl as i64) });
    }
}

/// Per-CPU `TSC_ADJUST`: firmware value at bring-up and the value kept.
pub struct Adjust { pub bootval: AtomicI64, pub adjusted: AtomicI64, pub stored: AtomicBool }

impl Adjust {
    /// # C: O(1)
    pub const fn new() -> Adjust { Adjust { bootval: AtomicI64::new(0), adjusted: AtomicI64::new(0), stored: AtomicBool::new(false) } }
}

impl Default for Adjust { fn default() -> Self { Adjust::new() } }

/// What `store_and_check` decided for one CPU.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum AdjustStep {
    /// No `TSC_ADJUST`: the warp test decides.
    Absent,
    /// First CPU of its package: keep (or, boot CPU, force to 0) and test.
    First { write: Option<i64> },
    /// A package sibling holds the reference: take its value; no test.
    Sibling { write: Option<i64>, differs: bool },
}

/// Record `bootval` for `cur`; with a package reference `rf`, align to its
/// adjusted value, else sanitize (boot CPU nonzero → 0 unless the platform
/// resets TSCs asynchronously). # C: O(1)
pub fn store_and_check(cur: &Adjust, rf: Option<&Adjust>, bootval: i64, boot: bool, async_resets: bool) -> AdjustStep {
    cur.bootval.store(bootval, Relaxed);
    cur.adjusted.store(bootval, Relaxed);
    cur.stored.store(true, Release);
    let Some(rf) = rf.filter(|r| r.stored.load(Acquire)) else {
        let write = (boot && bootval != 0 && !async_resets).then_some(0);
        if let Some(v) = write { cur.adjusted.store(v, Relaxed); }
        return AdjustStep::First { write };
    };
    let differs = bootval != rf.bootval.load(Relaxed);
    let want = rf.adjusted.load(Relaxed);
    let write = (bootval != want).then_some(want);
    if write.is_some() { cur.adjusted.store(want, Relaxed); }
    AdjustStep::Sibling { write, differs }
}
