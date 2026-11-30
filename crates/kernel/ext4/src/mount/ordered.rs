//! Ordered-data participation in an ext4 journal commit. The data submitter
//! may acquire mapping locks and start allocation handles, so it runs with
//! transaction admission open. Only the journal committers serialize here.

use alloc::collections::BTreeMap;
use alloc::sync::{Arc, Weak};
use core::sync::atomic::Ordering;

use super::{Mount, MountError, batch::BatchCommitGuard};
use crate::rootfs::framecache::Ext4FrameStore;

#[derive(Default)]
pub(crate) struct OrderedInodes {
    tid: u64,
    members: BTreeMap<(u32, usize), Weak<Ext4FrameStore>>,
}

impl super::MountState {
    /// Allocate the running metadata and ordered-data transaction number. # C: O(1)
    pub(super) fn ensure_running_generation(&mut self) -> u64 {
        if self.running_generation == 0 {
            self.next_generation = self.next_generation.wrapping_add(1).max(1);
            self.running_generation = self.next_generation;
        }
        self.running_generation
    }
}

pub(crate) struct OrderedCommit<'a>(&'a Mount);

impl Mount {
    /// Enroll the dirty inode before releasing its mapping/page lock. # C: O(log N)
    pub(crate) fn enroll_ordered(&self, store: &Arc<Ext4FrameStore>) {
        if !self.behaviour().data.orders_data() { return; }
        let mut state = self.state.lock();
        let tid = if state.ordered.tid > state.running_generation
            && state.ordered.tid > state.committed_generation {
            state.ordered.tid
        } else {
            state.ensure_running_generation()
        };
        state.ordered.tid = tid;
        let inode_tids = state.inode_generations.entry(store.ino).or_default();
        inode_tids.0 = inode_tids.0.max(tid);
        inode_tids.1 = inode_tids.1.max(tid);
        state.ordered.members.entry((store.ino, Arc::as_ptr(store) as usize))
            .or_insert_with(|| Arc::downgrade(store));
    }

    /// Find outstanding data for direct per-operation mounts as well. # C: O(log N)
    pub(super) fn has_ordered_inode(&self, ino: u32) -> bool {
        self.state.lock().ordered.members.range((ino, 0)..=(ino, usize::MAX)).next().is_some()
    }

    /// Wait for the sole publishing owner, outside mapping and transaction locks. # C: O(1)
    pub(crate) fn begin_ordered_commit(&self) -> Option<OrderedCommit<'_>> {
        let me = super::core::ctx_id();
        if self.commit_owner.load(Ordering::Acquire) == me
            || self.txn_owner.load(Ordering::Acquire) == me
            || self.state.lock().handles.contains_key(&me) { return None; }
        let claim = || self.commit_owner.compare_exchange(0, me, Ordering::AcqRel, Ordering::Acquire).is_ok();
        if !claim() {
            // SAFETY: commit callers hold neither an active journal handle nor a mapping lock.
            unsafe { sched::live::wait_event_uninterruptible(&self.batch_wait, claim); }
        }
        Some(OrderedCommit(self))
    }
}

impl<'a> OrderedCommit<'a> {
    /// Pin and submit this generation once, then close its metadata handles. # C: O(inodes + dirty pages)
    pub(super) fn submit(&self, gate: BatchCommitGuard<'a>) -> Result<BatchCommitGuard<'a>, MountError> {
        let mount = self.0;
        let (tid, members) = {
            let mut state = mount.state.lock();
            if state.ordered.members.is_empty() {
                // Even a metadata-only seal must route a concurrent dirty
                // publication to the next TID during journal/barrier I/O.
                state.ordered.tid = state.next_generation.wrapping_add(1).max(1);
                return Ok(gate);
            }
            let tid = state.ensure_running_generation();
            if state.batch && state.ordered.tid > tid { return Err(MountError::BlockIo); }
            let members = core::mem::take(&mut state.ordered.members);
            // Dirtying after this cut belongs to the following data submission,
            // even for an inode which also participates in this one.
            state.ordered.tid = tid.wrapping_add(1).max(1);
            (tid, members)
        };
        // A dirty store already pins itself. Snapshot strong references before
        // reopening admission, including stores whose last fd is closing.
        let mut pinned = members.into_iter().filter_map(|(key, w)| w.upgrade().map(|s| (key, s)))
            .collect::<alloc::vec::Vec<_>>();
        drop(gate);
        while let Some((key, store)) = pinned.pop() {
            if store.writeback().is_err() {
                let mut state = mount.state.lock();
                state.ordered.members.insert(key, Arc::downgrade(&store));
                for (id, unsubmitted) in &pinned {
                    state.ordered.members.entry(*id).or_insert_with(|| Arc::downgrade(unsubmitted));
                }
                state.ordered.tid = tid;
                return Err(MountError::BlockIo);
            }
            store.unpin_if_clean();
        }
        // For delalloc, dirtying alone publishes no disk mapping. For
        // nodelalloc the reservation remains unwritten. A writeback handle
        // stages conversion and supplies data before retiring, including any
        // concurrent handle which joined this metadata generation.
        let gate = mount.lock_journal_updates();
        let state = mount.state.lock();
        if state.batch && state.running_generation != tid { return Err(MountError::BlockIo); }
        drop(state);
        Ok(gate)
    }

    /// Complete submission before the caller takes an exclusive mapping lock. # C: O(inodes + dirty pages)
    pub(crate) fn submit_before_invalidation(&self) -> Result<(), MountError> {
        self.submit(self.0.lock_journal_updates()).map(drop)
    }
}

impl Drop for OrderedCommit<'_> {
    fn drop(&mut self) {
        self.0.commit_owner.store(0, Ordering::Release);
        self.0.batch_wait.wake_all();
    }
}
