//! `Resv`: the reservation object of one shared buffer — the fences of the
//! operations that still access it, each tagged with how it accesses it.
//!
//! Invariants:
//! - A query with usage `U` sees every fence whose usage is `U` or stronger
//!   (`Kernel < Write < Read < Bookkeep`).
//! - Adding a fence replaces a signaled fence, or a same-context fence the new
//!   one is later than or equal to when the old usage is no stronger; the list
//!   never holds two pending fences of one context at one usage.

use alloc::{sync::Arc, vec::Vec};

use sync::{Spinlock, TaskList as ResvLock};

use crate::{unwrap_merge, DmaFence, FenceWait};

/// How a fence's operation accesses the buffer, strongest first.
#[derive(Copy, Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum ResvUsage { Kernel = 0, Write = 1, Read = 2, Bookkeep = 3 }

impl ResvUsage {
    /// Usage an implicit-sync access must wait for: a writer waits for every
    /// reader and writer, a reader only for writers. # C: O(1)
    pub fn for_access(write: bool) -> Self { if write { ResvUsage::Read } else { ResvUsage::Write } }
}

pub struct Resv { fences: Spinlock<Vec<(Arc<DmaFence>, ResvUsage)>, ResvLock> }

impl Default for Resv {
    fn default() -> Self { Self { fences: Spinlock::new(Vec::new()) } }
}

fn later_or_same(new: &DmaFence, old: &DmaFence) -> bool {
    core::ptr::eq(new, old) || new.seqno() == old.seqno() || new.is_later(old)
}

impl Resv {
    pub fn new() -> Arc<Self> { Arc::new(Self::default()) }

    /// Track `fence` with `usage`. # C: O(fences)
    pub fn add_fence(&self, fence: Arc<DmaFence>, usage: ResvUsage) {
        let mut list = self.fences.lock();
        for slot in list.iter_mut() {
            let (old, old_usage) = (&slot.0, slot.1);
            if (old.context() == fence.context() && old_usage >= usage && later_or_same(&fence, old))
                || old.is_signaled() {
                *slot = (fence, usage);
                return;
            }
        }
        list.push((fence, usage));
    }

    /// Unsignaled fences a `usage` query sees. # C: O(fences)
    pub fn fences(&self, usage: ResvUsage) -> Vec<Arc<DmaFence>> {
        self.fences.lock().iter().filter(|(f, u)| *u <= usage && !f.is_signaled())
            .map(|(f, _)| Arc::clone(f)).collect()
    }

    /// Every fence a `usage` query sees has signaled. # C: O(fences)
    pub fn test_signaled(&self, usage: ResvUsage) -> bool { self.fences(usage).is_empty() }

    /// One fence for every fence a `usage` query sees: a signaled stub when
    /// none is pending. # C: O(n log n) fences
    pub fn singleton(&self, usage: ResvUsage) -> Arc<DmaFence> { unwrap_merge(&self.fences(usage)) }

    /// Sleep until every fence a `usage` query sees signaled. `deadline_ns`
    /// is absolute monotonic; 0 = none. # Sleeps: y # Ctx: process, no lock held
    pub fn wait(&self, usage: ResvUsage, interruptible: bool, deadline_ns: u64) -> FenceWait {
        for f in self.fences(usage) {
            match f.wait(interruptible, deadline_ns) {
                FenceWait::Signaled => {}
                other => return other,
            }
        }
        FenceWait::Signaled
    }
}
