//! `DmaFence`: a one-shot completion shared between a producer (a device
//! timeline) and any number of consumers (sync_file, syncobj, waiters).
//!
//! Invariants:
//! - `signaled` goes false -> true once; error and timestamp are fixed then.
//! - Callbacks run exactly once, after the state lock is dropped, in the
//!   signaling context. Container propagation (array members, chain points)
//!   is iterative, so a long timeline cannot recurse on the kernel stack.
//! - A seqno is assigned once (`emit`) before the fence leaves its producer.

use alloc::{boxed::Box, sync::{Arc, Weak}, vec::Vec};
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, AtomicUsize, Ordering};

use sched::live::WaitList;
use sync::{Spinlock, TaskList as FenceLock};

/// Driver and timeline name of the shared signaled fence.
pub const FENCE_DRIVER_STUB: &str = "stub";

/// Handle that removes a registered callback before it runs.
pub type CallbackId = u64;

/// Outcome of a blocking fence wait.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum FenceWait { Signaled, Interrupted, TimedOut }

pub(crate) struct ArrayData { pub(crate) fences: Vec<Arc<DmaFence>>, pub(crate) pending: AtomicUsize, pub(crate) error: AtomicI32 }

pub(crate) struct ChainData {
    /// Previous timeline point; replaced by its own predecessor once its
    /// contained fence signaled (walk garbage collection).
    pub(crate) prev: Spinlock<Option<Arc<DmaFence>>, FenceLock>,
    pub(crate) prev_seqno: u64,
    pub(crate) fence: Arc<DmaFence>,
}

pub(crate) enum Kind { Plain, Array(ArrayData), Chain(ChainData) }

type Func = Box<dyn FnOnce(&DmaFence) + Send>;

pub(crate) enum Callback {
    Func(CallbackId, Func),
    /// Member of an array fence completed.
    ArrayMember(Weak<DmaFence>),
    /// A contained fence of a chain completed; re-evaluate the chain.
    ChainRecheck(Weak<DmaFence>),
}

struct State { error: i32, timestamp_ns: u64, next_id: CallbackId, callbacks: Vec<Callback> }

pub struct DmaFence {
    context: u64,
    seqno: AtomicU64,
    seqno64: bool,
    driver: &'static str,
    timeline: &'static str,
    pub(crate) kind: Kind,
    signaled: AtomicBool,
    state: Spinlock<State, FenceLock>,
    wait: WaitList,
}

/// Monotonic clock for signal timestamps and wait deadlines. # C: O(1)
pub(crate) fn now_ns() -> u64 { sched::live::timer_list::now_ns() }

impl DmaFence {
    pub(crate) fn build(context: u64, seqno: u64, seqno64: bool, driver: &'static str,
        timeline: &'static str, kind: Kind) -> Self {
        Self { context, seqno: AtomicU64::new(seqno), seqno64, driver, timeline, kind,
            signaled: AtomicBool::new(false),
            state: Spinlock::new(State { error: 0, timestamp_ns: 0, next_id: 1, callbacks: Vec::new() }),
            wait: WaitList::new() }
    }

    /// Pending fence on a 32-bit timeline. # C: O(1)
    pub fn new(context: u64, seqno: u64, driver: &'static str, timeline: &'static str) -> Arc<Self> {
        Arc::new(Self::build(context, seqno, false, driver, timeline, Kind::Plain))
    }

    /// Assign the seqno once the producer orders the fence on its timeline.
    /// # C: O(1)
    pub fn emit(&self, seqno: u64) { self.seqno.store(seqno, Ordering::Release); }

    /// Fresh signaled fence (context 0) carrying `timestamp_ns`. # C: O(1)
    pub fn private_stub(timestamp_ns: u64) -> Arc<Self> {
        let f = Arc::new(Self::build(0, 0, false, FENCE_DRIVER_STUB, FENCE_DRIVER_STUB, Kind::Plain));
        f.signal_timestamp(timestamp_ns);
        f
    }

    /// Shared signaled fence. # C: O(1)
    pub fn stub() -> Arc<Self> {
        static STUB: Spinlock<Option<Arc<DmaFence>>, FenceLock> = Spinlock::new(None);
        let mut g = STUB.lock();
        g.get_or_insert_with(|| DmaFence::private_stub(now_ns())).clone()
    }

    pub fn context(&self) -> u64 { self.context }
    pub fn seqno(&self) -> u64 { self.seqno.load(Ordering::Acquire) }
    pub fn seqno64(&self) -> bool { self.seqno64 }
    pub fn driver_name(&self) -> &'static str { self.driver }
    pub fn timeline_name(&self) -> &'static str { self.timeline }
    pub fn is_chain(&self) -> bool { matches!(self.kind, Kind::Chain(_)) }
    pub fn is_signaled(&self) -> bool { self.signaled.load(Ordering::Acquire) }

    /// Members of an array fence; `None` for any other fence. # C: O(1)
    pub fn array_members(&self) -> Option<&[Arc<DmaFence>]> {
        match &self.kind { Kind::Array(a) => Some(&a.fences), _ => None }
    }

    /// 0 while pending, 1 when signaled cleanly, the negative error when
    /// signaled in error. # C: O(1)
    pub fn status(&self) -> i32 {
        if !self.is_signaled() { return 0; }
        let e = self.state.lock().error;
        if e != 0 { e } else { 1 }
    }

    /// Signal timestamp; 0 while pending. # C: O(1)
    pub fn timestamp_ns(&self) -> u64 {
        if !self.is_signaled() { return 0; }
        self.state.lock().timestamp_ns
    }

    /// Record a completion error (negative errno) before signaling; ignored
    /// once signaled. # C: O(1)
    pub fn set_error(&self, error: i32) {
        let mut s = self.state.lock();
        if !self.is_signaled() && error < 0 { s.error = error; }
    }

    /// `self` is after `other` on their shared context. # C: O(1)
    pub fn is_later(&self, other: &DmaFence) -> bool {
        crate::seqno_is_later(self.seqno64, self.seqno(), other.seqno())
    }

    /// Deadline hint. No timeline in this kernel adjusts its clocks from a
    /// hint, so the hint is accepted and has no effect. # C: O(1)
    pub fn set_deadline(&self, _deadline_ns: u64) {}

    /// Run `f` once this fence signals. `None` when already signaled: `f` is
    /// dropped without running. # C: O(1)
    pub fn add_callback(&self, f: impl FnOnce(&DmaFence) + Send + 'static) -> Option<CallbackId> {
        let mut s = self.state.lock();
        if self.is_signaled() { return None; }
        let id = s.next_id;
        s.next_id += 1;
        s.callbacks.push(Callback::Func(id, Box::new(f)));
        Some(id)
    }

    /// Remove a callback that has not run. # C: O(callbacks)
    pub fn remove_callback(&self, id: CallbackId) -> bool {
        let mut s = self.state.lock();
        let Some(i) = s.callbacks.iter().position(|c| matches!(c, Callback::Func(cid, _) if *cid == id))
            else { return false };
        let cb = s.callbacks.swap_remove(i);
        drop(s);
        drop(cb);
        true
    }

    /// Register an internal propagation edge; false when already signaled.
    pub(crate) fn add_edge(&self, cb: Callback) -> bool {
        let mut s = self.state.lock();
        if self.is_signaled() { return false; }
        s.callbacks.push(cb);
        true
    }

    /// Signal now. False when already signaled. # C: O(callbacks + propagated)
    pub fn signal(self: &Arc<Self>) -> bool { self.signal_timestamp(now_ns()) }

    /// Signal with an explicit timestamp. # C: O(callbacks + propagated)
    pub fn signal_timestamp(self: &Arc<Self>, timestamp_ns: u64) -> bool {
        signal_all(Arc::clone(self), timestamp_ns)
    }

    /// Sleep until signaled. `deadline_ns` is absolute monotonic; 0 = none.
    /// # Sleeps: y # Ctx: process, no lock held
    pub fn wait(&self, interruptible: bool, deadline_ns: u64) -> FenceWait {
        if self.is_signaled() { return FenceWait::Signaled; }
        let state = if interruptible { sched::WaitState::Interruptible } else { sched::WaitState::Uninterruptible };
        // SAFETY: callers wait in process context holding no lock a signaler
        // takes; signal_all wakes `self.wait` after publishing `signaled`.
        let out = unsafe { sched::live::wait_event(&self.wait, state, deadline_ns, now_ns, || self.is_signaled()) };
        match out {
            sched::WaitOutcome::Ready => FenceWait::Signaled,
            sched::WaitOutcome::Interrupted => FenceWait::Interrupted,
            sched::WaitOutcome::TimedOut => FenceWait::TimedOut,
        }
    }

    /// Wake a caller-owned wait list when this fence signals; `None` when
    /// already signaled. # C: O(1)
    pub fn add_waker(&self, wq: &Arc<WaitList>) -> Option<CallbackId> {
        let wq = Arc::clone(wq);
        self.add_callback(move |_| wq.wake_all())
    }
}

enum Work { Signal(Arc<DmaFence>, i32), Recheck(Arc<DmaFence>) }

/// Signal `first`, then every container whose completion it completes.
fn signal_all(first: Arc<DmaFence>, timestamp_ns: u64) -> bool {
    let mut work = alloc::vec![Work::Signal(first, 0)];
    let mut first_done = None;
    while let Some(item) = work.pop() {
        let fence = match item {
            Work::Signal(f, e) => { if e < 0 { f.set_error(e); } f }
            Work::Recheck(chain) => {
                if crate::chain::arm(&chain) { work.push(Work::Signal(chain, 0)); }
                continue;
            }
        };
        let (callbacks, error) = {
            let mut s = fence.state.lock();
            if fence.is_signaled() { (None, 0) } else {
                s.timestamp_ns = timestamp_ns;
                fence.signaled.store(true, Ordering::Release);
                (Some(core::mem::take(&mut s.callbacks)), s.error)
            }
        };
        if first_done.is_none() { first_done = Some(callbacks.is_some()); }
        let Some(callbacks) = callbacks else { continue };
        fence.wait.wake_all();
        for cb in callbacks {
            match cb {
                Callback::Func(_, f) => f(&fence),
                Callback::ArrayMember(w) => {
                    let Some(parent) = w.upgrade() else { continue };
                    let Kind::Array(a) = &parent.kind else { continue };
                    if error < 0 { let _ = a.error.compare_exchange(0, error, Ordering::AcqRel, Ordering::Acquire); }
                    if a.pending.fetch_sub(1, Ordering::AcqRel) == 1 {
                        let e = a.error.load(Ordering::Acquire);
                        work.push(Work::Signal(parent, e));
                    }
                }
                Callback::ChainRecheck(w) => {
                    if let Some(chain) = w.upgrade() { work.push(Work::Recheck(chain)); }
                }
            }
        }
    }
    first_done.unwrap_or(false)
}

impl Drop for DmaFence {
    /// Unlink a uniquely owned predecessor run iteratively: dropping a long
    /// timeline must not recurse once per point.
    fn drop(&mut self) {
        let Kind::Chain(c) = &self.kind else { return };
        let mut prev = c.prev.lock().take();
        while let Some(p) = prev {
            let Ok(owned) = Arc::try_unwrap(p) else { return };
            prev = match &owned.kind { Kind::Chain(pc) => pc.prev.lock().take(), _ => None };
            drop(owned);
        }
    }
}
