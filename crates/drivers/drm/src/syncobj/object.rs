//! `drm_syncobj`: a replaceable fence slot. A binary syncobj holds one fence;
//! a timeline syncobj holds the newest chain point. Waiters for a fence that
//! is not submitted yet and eventfd registrations are re-evaluated whenever
//! the slot changes.

use alloc::{sync::Arc, vec::Vec};
use core::sync::atomic::{AtomicU64, Ordering};

use dma_buf::{chain_create, chain_find_seqno, ChainPoint, DmaFence};
use sched::live::WaitList;
use sync::Spinlock;

/// Syncobj slot lock: ranks below the fence state locks it nests over.
pub(crate) struct SyncobjLock;
impl sync::LockClass for SyncobjLock { fn rank() -> u16 { 98 } fn name() -> &'static str { "Syncobj" } }

/// A sleeping caller woken by slot changes and fence signals.
pub(crate) struct Waiter { pub(crate) wq: WaitList, gen: AtomicU64 }

impl Waiter {
    pub(crate) fn new() -> Arc<Self> { Arc::new(Self { wq: WaitList::new(), gen: AtomicU64::new(0) }) }
    pub(crate) fn generation(&self) -> u64 { self.gen.load(Ordering::Acquire) }
    pub(crate) fn wake(&self) { self.gen.fetch_add(1, Ordering::AcqRel); self.wq.wake_all(); }
}

/// An eventfd to signal once `point` is available (`WAIT_AVAILABLE`) or
/// signaled.
pub(crate) struct EventfdEntry { pub(crate) file: vfs::FileRef, pub(crate) point: u64, pub(crate) flags: u32 }

struct State { fence: Option<Arc<DmaFence>>, waiters: Vec<Arc<Waiter>>, eventfds: Vec<EventfdEntry> }

pub struct Syncobj { state: Spinlock<State, SyncobjLock> }

/// The fence covering `point` in `fence`'s timeline; `None` = not submitted.
/// A collected (already signaled) point resolves to the signaled stub.
/// # C: O(points)
pub(crate) fn resolve_point(fence: Option<Arc<DmaFence>>, point: u64) -> Option<Arc<DmaFence>> {
    match chain_find_seqno(fence?, point) {
        ChainPoint::NotSubmitted => None,
        ChainPoint::Fence(Some(f)) => Some(f),
        ChainPoint::Fence(None) => Some(DmaFence::stub()),
    }
}

impl Syncobj {
    pub fn new() -> Arc<Self> {
        Arc::new(Self { state: Spinlock::new(State { fence: None, waiters: Vec::new(), eventfds: Vec::new() }) })
    }

    /// Current slot content. # C: O(1)
    pub fn fence(&self) -> Option<Arc<DmaFence>> { self.state.lock().fence.clone() }

    /// Replace the slot (`None` resets it). # C: O(waiters + eventfds)
    pub fn replace_fence(&self, fence: Option<Arc<DmaFence>>) {
        let mut st = self.state.lock();
        let changed = match (&st.fence, &fence) {
            (Some(a), Some(b)) => !Arc::ptr_eq(a, b),
            (None, None) => false,
            _ => true,
        };
        let old = core::mem::replace(&mut st.fence, fence);
        let fire = if changed { Self::changed_locked(&mut st) } else { Fire::default() };
        drop(st);
        drop(old);
        fire.run();
    }

    /// Append timeline point `point` carrying `fence`. # C: O(points walked)
    pub fn add_point(&self, fence: Arc<DmaFence>, point: u64) {
        let mut st = self.state.lock();
        let prev = st.fence.take();
        st.fence = Some(chain_create(prev, fence, point));
        let fire = Self::changed_locked(&mut st);
        drop(st);
        fire.run();
    }

    /// Install a fresh signaled fence (`SYNCOBJ_SIGNAL`, CREATE_SIGNALED).
    /// # C: O(waiters)
    pub fn assign_signaled(&self) {
        self.replace_fence(Some(DmaFence::private_stub(sched::live::timer_list::now_ns())));
    }

    pub(crate) fn add_waiter(&self, w: &Arc<Waiter>) { self.state.lock().waiters.push(Arc::clone(w)); }

    pub(crate) fn remove_waiter(&self, w: &Arc<Waiter>) {
        let removed = {
            let mut st = self.state.lock();
            st.waiters.iter().position(|x| Arc::ptr_eq(x, w)).map(|i| st.waiters.swap_remove(i))
        };
        drop(removed);
    }

    /// Register an eventfd and evaluate it at once. # C: O(points walked)
    pub(crate) fn add_eventfd(&self, entry: EventfdEntry) {
        let mut st = self.state.lock();
        st.eventfds.push(entry);
        let fire = Self::eventfds_locked(&mut st);
        drop(st);
        fire.run();
    }

    fn changed_locked(st: &mut State) -> Fire {
        let mut fire = Self::eventfds_locked(st);
        fire.waiters = st.waiters.clone();
        fire
    }

    /// Settle every eventfd whose point is now available. Signals run after
    /// the slot lock drops.
    fn eventfds_locked(st: &mut State) -> Fire {
        let mut fire = Fire::default();
        let entries = core::mem::take(&mut st.eventfds);
        for e in entries {
            let Some(f) = resolve_point(st.fence.clone(), e.point) else { st.eventfds.push(e); continue };
            if e.flags & crate::DRM_SYNCOBJ_WAIT_FLAGS_WAIT_AVAILABLE != 0 { fire.eventfds.push(e.file); continue; }
            let file = e.file.clone();
            if f.add_callback(move |_| super::eventfd::signal(&file)).is_none() { fire.eventfds.push(e.file); }
        }
        fire
    }
}

/// Wakes and eventfd signals deferred past the slot lock.
#[derive(Default)]
struct Fire { waiters: Vec<Arc<Waiter>>, eventfds: Vec<vfs::FileRef> }

impl Fire {
    fn run(self) {
        for w in self.waiters { w.wake(); }
        for f in self.eventfds { super::eventfd::signal(&f); }
    }
}
