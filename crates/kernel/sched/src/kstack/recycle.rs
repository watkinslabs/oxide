//! Kernel-stack slot recycling. A freed slot's pages are unmapped with a
//! LOCAL invalidate only, so any other CPU that touched the old stack may
//! still hold its translation. The slot's VA is handed out again only after
//! a purge has flushed it on every CPU (Linux vmap lazy purge: freed areas
//! wait on a lazy list and `flush_tlb_kernel_range` runs before reuse).

use sync::{KStack as KStackLock, Spinlock};

use super::MAX_STACKS;

/// Freed slots flushed per purge; amortizes the cross-CPU round trip the
/// way the vmap lazy threshold does.
pub(super) const PURGE_BATCH: usize = 32;

pub(super) struct FreeList { slots: [u32; MAX_STACKS], len: usize }
impl FreeList {
    pub(super) const fn new() -> Self { Self { slots: [0; MAX_STACKS], len: 0 } }
    fn push(&mut self, s: u32) { if self.len < MAX_STACKS { self.slots[self.len] = s; self.len += 1; } }
    fn pop(&mut self) -> Option<u32> { if self.len == 0 { None } else { self.len -= 1; Some(self.slots[self.len]) } }
}

/// Freed slots: `flushed` are safe to reuse; `lazy` still need a purge.
pub(super) struct Recycler { flushed: FreeList, lazy: FreeList }

/// One allocation decision taken under the recycler lock.
pub(super) enum Take {
    Slot(u32),
    /// Flush these on every CPU, then return them with `purged`.
    Purge([u32; PURGE_BATCH], usize),
    Fresh,
    Exhausted,
}

impl Recycler {
    pub(super) const fn new() -> Self { Self { flushed: FreeList::new(), lazy: FreeList::new() } }

    /// A freed slot; its stale translations may survive on other CPUs.
    /// # C: O(1)
    pub(super) fn release(&mut self, slot: u32) { self.lazy.push(slot); }

    /// Prefer an already-flushed slot, then a never-used one; purge a batch
    /// once the lazy list is full or no never-used slot is left. # C: O(batch)
    pub(super) fn take(&mut self, fresh_left: bool) -> Take {
        if let Some(slot) = self.flushed.pop() { return Take::Slot(slot); }
        if self.lazy.len >= PURGE_BATCH || (!fresh_left && self.lazy.len != 0) {
            let mut batch = [0u32; PURGE_BATCH];
            let mut n = 0;
            while n < PURGE_BATCH {
                let Some(slot) = self.lazy.pop() else { break };
                batch[n] = slot;
                n += 1;
            }
            return Take::Purge(batch, n);
        }
        if fresh_left { Take::Fresh } else { Take::Exhausted }
    }

    /// Slots whose flush on every CPU has completed. # C: O(batch)
    pub(super) fn purged(&mut self, slots: &[u32]) { for &slot in slots { self.flushed.push(slot); } }
}

/// Pick a slot for a new stack. `fresh` claims a never-used slot (`None`
/// when the window is exhausted); `flush` must invalidate the given slots
/// on every CPU and return only after all have done so. The recycler lock
/// is never held across `flush`. # Sleeps: n # C: O(batch) + flush
pub(super) fn next_slot(rec: &Spinlock<Recycler, KStackLock>, fresh_left: impl Fn() -> bool,
    mut fresh: impl FnMut() -> Option<u32>, mut flush: impl FnMut(&[u32])) -> Option<u32> {
    loop {
        let step = rec.lock().take(fresh_left());
        match step {
            Take::Slot(slot) => return Some(slot),
            Take::Purge(batch, n) => {
                flush(&batch[..n]);
                rec.lock().purged(&batch[..n]);
            }
            Take::Fresh => if let Some(slot) = fresh() { return Some(slot) },
            Take::Exhausted => return None,
        }
    }
}

#[cfg(test)]
#[path = "recycle/tests.rs"]
mod tests;
