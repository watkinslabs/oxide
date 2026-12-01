//! Running forget/revoke records retire earlier checkpoint versions at commit.
use alloc::collections::BTreeSet;
use crate::mount::{JournalForget, MountState};

/// One transaction owns disjoint forget and revoke membership. Set length is
/// the authoritative revoke count; no mutable count mirrors membership.
#[derive(Default)]
pub(crate) struct RunningForgets {
    forgotten: BTreeSet<u64>,
    revoked: BTreeSet<u64>,
}

impl RunningForgets {
    /// Empty running retirement membership. # C: O(1)
    pub(crate) fn new() -> Self { Self::default() }
    /// Set one retirement kind, removing its previous membership. # C: O(log N)
    pub(crate) fn insert(&mut self, lba: u64, kind: JournalForget) {
        match kind {
            JournalForget::Forget => { self.revoked.remove(&lba); self.forgotten.insert(lba); }
            JournalForget::Revoke => { self.forgotten.remove(&lba); self.revoked.insert(lba); }
        }
    }
    /// Cancel retirement before canonical live rewrite. # C: O(log N)
    pub(crate) fn cancel(&mut self, lba: u64) -> bool {
        let forgotten = self.forgotten.remove(&lba);
        self.revoked.remove(&lba) || forgotten
    }
    /// Whether either retirement set has members. # C: O(1)
    pub(crate) fn is_empty(&self) -> bool { self.forgotten.is_empty() && self.revoked.is_empty() }
    /// Exact emitted revoke count from canonical membership. # C: O(1)
    pub(crate) fn revoke_count(&self) -> usize { self.revoked.len() }
    /// Ordered emitted revoke traversal. # C: O(1) construction, O(N) traversal
    pub(crate) fn revokes(&self) -> impl Iterator<Item = &u64> { self.revoked.iter() }
    // Checkpoint retirement has no block ordering dependency, but retain the
    // prior sorted union so callers never inherit incidental set ordering.
    /// Ordered retirement union. # C: O(1) construction, O(N) traversal
    pub(crate) fn blocks(&self) -> impl Iterator<Item = &u64> { self.forgotten.union(&self.revoked) }
    /// Retire both sets after transaction finish. # C: O(N)
    pub(crate) fn clear(&mut self) { self.forgotten.clear(); self.revoked.clear(); }
}

impl MountState {
    pub(super) fn needs_new_revoke(&self, lba: u64) -> bool {
        !self.running_forgets.revoked.contains(&lba) &&
            (self.running_buffers.as_ref().is_some_and(|dirty| dirty.contains(&lba))
             || self.metadata_buffers.get(&lba).is_some_and(|entry| entry.checkpoint_refs != 0))
    }

    /// Install retirement and pending reuse in the same publication as the bitmap.
    /// # C: O(N freed * log N metadata)
    pub(super) fn record_freed_metadata(&mut self, blocks: &[u64], kind: Option<JournalForget>) -> usize {
        let mut released = 0;
        for &lba in blocks {
            let running = self.running_buffers.as_mut().is_some_and(|dirty| dirty.remove(&lba));
            released += usize::from(running);
            let checkpointed = self.metadata_buffers.get(&lba).is_some_and(|entry| entry.checkpoint_refs != 0);
            if running || checkpointed {
                if let Some(kind) = kind { self.running_forgets.insert(lba, kind); }
            }
            if let Some(entry) = self.metadata_buffers.get_mut(&lba) { entry.current = None; }
            self.classify_metadata(lba);
            if self.running_buffers.is_some() { self.pending_frees.insert(lba..lba + 1); }
        }
        released
    }
}

impl MountState {
    /// The freeing record is durable. Superseded home images may now retire;
    /// on-disk redo is protected by the committed revoke or full-data mode.
    /// Checkpoint I/O is serialized by the existing transaction owner.
    /// # C: O(N forgotten * N pending transactions * log N versions)
    pub(crate) fn commit_metadata_forgets(&mut self) {
        let forgotten: alloc::vec::Vec<_> = self.running_forgets.blocks().copied().collect();
        for lba in forgotten {
            let mut released = 0;
            for transaction in &mut self.pending_checkpoints {
                if transaction.staged.remove(&lba).is_some() { released += 1; }
            }
            if released != 0 {
                let entry = self.metadata_buffers.get_mut(&lba).expect("forgotten checkpoint owner");
                entry.checkpoint_refs = entry.checkpoint_refs.checked_sub(released).expect("forgotten checkpoint references");
            }
            self.classify_metadata(lba);
        }
    }
}

#[cfg(test)]
#[path = "tests/forgets.rs"]
mod tests;
