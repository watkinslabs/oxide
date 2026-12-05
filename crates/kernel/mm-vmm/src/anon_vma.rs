// Anon-VMA reverse mapping, matching Linux's anonymous-page rmap semantics.
//
// One `AnonVma` per anonymous-VMA family. Every VMA in that family
// (the original + every fork descendant + every COW-split VMA) holds
// an `Arc<AnonVma>`. The AnonVma carries a chain of `RmapTarget`
// edges — one per VMA — so a page-mapped frame can be mapped back
// to every (mm, vma_range) that potentially references it.
//
// Linux design points kept:
// - Lazy AnonVma: created on the first anonymous page fault; cloned
//   into child VMAs at fork time so siblings share one chain.
// - `Weak<AddressSpace>` references: when an AS dies, its targets
//   stay in the chain as dangling weaks, lazily filtered by `walk`.
//   Linux uses anon_vma_chain unlinking; weak-pruning is the same
//   end-state with simpler bookkeeping.
//
// Linux design points NOT yet kept:
// - Hierarchical anon_vma (`anon_vma->root` + parent pointers):
//   a forked child gets its own anon_vma rooted at the parent's, so
//   the parent doesn't enumerate child-only pages on rmap_walk.
//   Our v1 keeps a single flat chain; rmap_walk visits every
//   relative regardless. PTE check at the walk site filters out
//   irrelevant ones.
// - File-backed rmap (`address_space->i_mmap`): TODO once VFS shared
//   mmap lands.

use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};
use sync::{AnonVma as AnonVmaClass, Spinlock};

use crate::address_space::AddressSpace;

/// One edge in the AnonVma → VMA chain. `mm` is `Weak` so a dropped
/// AS doesn't keep the rmap alive; `walk` upgrades on visit and
/// silently skips dangling entries.
pub struct RmapTarget {
    first: u64,
    seq: u64,
    pub mm:    Weak<AddressSpace>,
    pub start: u64,
    pub end:   u64,
}

/// Anon-VMA. Tracks every VMA that references the
/// anonymous family; stored on each VMA via `Vma::anon_vma`.
struct Chain { next: u64, targets: Vec<RmapTarget> }

pub struct AnonVma {
    chain: Spinlock<Chain, AnonVmaClass>,
    /// Stable family id (debug/audit).
    pub id: u64,
}

static ANON_VMA_NEXT_ID: AtomicUsize = AtomicUsize::new(1);

impl AnonVma {
    /// Allocate a fresh anon_vma with no edges. Caller must `attach`
    /// the originating VMA before returning to userspace.
    /// # C: O(1)
    pub fn new() -> Arc<Self> {
        let id = ANON_VMA_NEXT_ID.fetch_add(1, Ordering::Relaxed) as u64;
        Arc::new(Self {
            chain: Spinlock::new(Chain { next: 1, targets: Vec::new() }),
            id,
        })
    }

    /// Attach an isolated anonymous family starting at page zero. # C: O(N_edges)
    #[cfg(test)]
    fn attach(&self, mm: Weak<AddressSpace>, start: u64, end: u64) {
        self.attach_at(mm, start, end, 0);
    }

    /// Publish an exact VMA range and its first family page. # C: O(N_edges)
    pub fn attach_at(&self, mm: Weak<AddressSpace>, start: u64, end: u64, first: u64) {
        let mut g = self.chain.lock();
        if let Some(t) = g.targets.iter_mut().find(|t| t.mm.ptr_eq(&mm) && t.start == start && t.end == end) {
            t.first = first;
            return;
        }
        let seq = g.next;
        g.next = seq.checked_add(1).expect("anon rmap sequence exhausted");
        g.targets.push(RmapTarget { seq, mm, start, end, first });
    }

    /// Publish a tree mutation under one chain lock. # C: O(N log K + K)
    pub(crate) fn replace(&self, mm: &Weak<AddressSpace>, old: &[u64], new: &[crate::tree::Span]) {
        let mut chain = self.chain.lock();
        if !old.is_empty() {
            chain.targets.retain(|t| !t.mm.ptr_eq(mm) || old.binary_search(&t.start).is_err());
        }
        for s in new {
            let seq = chain.next;
            chain.next = seq.checked_add(1).expect("anon rmap sequence exhausted");
            chain.targets.push(RmapTarget { seq, mm: mm.clone(), start: s.start, end: s.end, first: s.first });
        }
    }

    /// Remove the first edge matching `(mm, start, end)`. Used by
    /// `munmap` and AS teardown so we don't leak chain entries on
    /// long-lived anon_vmas.
    /// # C: O(N_edges)
    pub fn detach(&self, mm: &Weak<AddressSpace>, start: u64, end: u64) {
        let mm_ptr = mm.as_ptr();
        let mut g = self.chain.lock();
        if let Some(idx) = g.targets.iter().position(|t| {
            t.mm.as_ptr() == mm_ptr && t.start == start && t.end == end
        }) {
            g.targets.remove(idx);
        }
    }

    /// Visit surviving edges attached at the beginning of this walk. Pin each
    /// target mm and release the index before entering the mapping or PTE locks.
    /// Detach and reattach can run inside a callback. # C: O(N_edges log N_edges)
    pub fn walk<F: FnMut(&Arc<AddressSpace>, u64, u64)>(&self, mut f: F) {
        self.walk_targets(|mm, start, end, _| f(mm, start, end));
    }

    /// Lookup one family page across split or relocated mappings. # C: O(N_edges log N_edges)
    pub fn walk_page(&self, index: u64, mut f: impl FnMut(&Arc<AddressSpace>, u64)) {
        self.walk_targets(|mm, start, end, first| {
            let Some(delta) = index.checked_sub(first) else { return; };
            if delta < (end - start) / hal::PAGE_SIZE_BYTES { f(mm, start + delta * hal::PAGE_SIZE_BYTES); }
        });
    }

    fn walk_targets(&self, mut f: impl FnMut(&Arc<AddressSpace>, u64, u64, u64)) {
        let end = self.chain.lock().next;
        let mut after = 0;
        loop {
            let candidate = {
                let g = self.chain.lock();
                let index = g.targets.partition_point(|t| t.seq <= after);
                g.targets[index..].iter().take_while(|t| t.seq < end)
                    .find_map(|t| Some((t.seq, t.mm.upgrade()?, t.start, t.end, t.first)))
            };
            let Some((seq, mm, start, end, first)) = candidate else { break; };
            after = seq;
            f(&mm, start, end, first);
        }
    }

    /// Number of currently-live targets (filters dangling weaks).
    /// Hot path for tests + `/proc` accounting.
    /// # C: O(N_edges)
    pub fn live_target_count(&self) -> usize {
        let g = self.chain.lock();
        g.targets.iter().filter(|t| t.mm.strong_count() != 0).count()
    }

    /// Total chain length including dangling entries. Used by
    /// `gc_dangling` to decide whether a compaction pass is worth it.
    /// # C: O(1)
    pub fn raw_chain_len(&self) -> usize {
        self.chain.lock().targets.len()
    }

    /// Sweep dangling Weak entries out of the chain. Called on
    /// AS teardown so long-lived anon_vmas don't leak slots.
    /// # C: O(N_edges)
    pub fn gc_dangling(&self) {
        let mut g = self.chain.lock();
        g.targets.retain(|t| t.mm.strong_count() != 0);
    }
}

#[cfg(test)]
mod tests;
