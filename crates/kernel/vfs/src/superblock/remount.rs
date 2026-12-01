//! All live mount instances, including detached ones, participate in the
//! superblock's readonly transition. Counts stay with the mounts themselves.

use super::{SuperBlock, FREEZE_WAIT_LOCK};
use alloc::{sync::{Arc, Weak}, vec::Vec};
use core::sync::atomic::Ordering;
use crate::{mount::Mount, KResult, VfsError};

pub(super) struct ReadonlyTransition<'a>(&'a SuperBlock);

impl Drop for ReadonlyTransition<'_> {
    fn drop(&mut self) { self.0.s_readonly_remount.store(false, Ordering::SeqCst); }
}

impl SuperBlock {
    /// # C: O(log mounts)
    pub(crate) fn link_mount(&self, m: &Arc<Mount>) {
        self.s_mounts.with(|mounts| mounts.insert(m.mnt_id, Arc::downgrade(m)));
    }

    /// # C: O(log mounts)
    pub(crate) fn unlink_mount(&self, id: u64) { self.s_mounts.with(|mounts| mounts.remove(&id)); }

    pub(crate) fn readonly_transition(&self) -> bool {
        self.s_readonly_remount.load(Ordering::SeqCst)
    }

    /// Observe attached mounts and detached mounts with outstanding pins.
    /// Each entry was live when sampled. # C: O(mount instances)
    pub fn live_mounts(&self) -> KResult<Vec<Arc<Mount>>> {
        let mut mounts = Vec::new();
        self.s_mounts.with(|instances| -> KResult<()> {
            mounts.try_reserve(instances.len()).map_err(|_| VfsError::Enomem)?;
            mounts.extend(instances.values().filter_map(Weak::upgrade).filter(|m| m.has_live_refs()));
            Ok(())
        })?;
        Ok(mounts)
    }

    /// Caller holds s_umount exclusively. In-flight namespace writes, shared
    /// writable page faults, and file-lifetime mount references exclude RO.
    pub(super) fn start_readonly_change(&self, going_ro: bool) -> KResult<ReadonlyTransition<'_>> {
        {
            let _gate = FREEZE_WAIT_LOCK.lock();
            if going_ro && self.s_writers_count[..2].iter().any(|c| c.load(Ordering::Acquire) != 0) {
                return Err(VfsError::Ebusy);
            }
            self.s_readonly_remount.store(true, Ordering::SeqCst);
        }
        let transition = ReadonlyTransition(self);
        if !going_ro { return Ok(transition); }
        let mounts = self.live_mounts()?;
        if mounts.iter().any(|m| m.writers() > 0) { return Err(VfsError::Ebusy); }
        Ok(transition)
    }
}
