//! Close preallocation admission and free only unleased allocated owners.
use alloc::{sync::Arc, vec::Vec};
use crate::{Mount, MountError};

impl Mount {
    /// Close this inode's PA admission; retained leases preserve ownership
    /// until their allocation context retires. # C: O(N_inode_PAs + release I/O)
    pub(crate) fn release_inode_prealloc(&self, ino: u32) -> Result<(), MountError> {
        let removed = {
            let mut state = self.state.lock();
            let mut removed = Vec::new();
            if let Some(entries) = state.inode_prealloc.get_mut(&ino) {
                entries.retain(|pa| {
                    pa.close();
                    if pa.leased() { return true; }
                    removed.push(Arc::clone(pa));
                    false
                });
                if entries.is_empty() { state.inode_prealloc.remove(&ino); }
            }
            removed
        };
        self.free_removed_inode_prealloc(ino, removed).map(|_| ())
    }

    /// Close all inode preallocation owners before final mount teardown. # C: O(N PAs)
    pub(crate) fn release_all_inode_prealloc(&self) -> Result<(), MountError> {
        let inos: Vec<_> = self.state.lock().inode_prealloc.keys().copied().collect();
        for ino in inos { self.release_inode_prealloc(ino)?; }
        Ok(())
    }

    /// Drop unleased locality reservations from the in-core buddy view.
    /// # C: O(N_group_PAs)
    pub(crate) fn release_all_group_prealloc(&self) -> Result<(), MountError> {
        self.discard_group_preallocations(u32::MAX).map(|_| ())
    }

    /// Reclaim complete locality reservations in filesystem group order.
    /// Busy prefixes remain indexed throughout their actual bitmap claim.
    /// # C: O(N_groups * N_group_PAs)
    pub(crate) fn discard_group_preallocations(&self, needed: u32) -> Result<u32, MountError> {
        if needed == 0 { return Ok(0); }
        let groups = self.group_count();
        let (removed, free) = {
            let mut state = self.state.lock();
            let mut removed = Vec::new();
            let mut free = 0u32;
            for group in 0..groups {
                if free >= needed { break; }
                for (&key, entries) in state.group_prealloc.iter_mut() {
                    let owner_group = key.1;
                    if owner_group != group { continue; }
                    entries.retain(|pa| {
                        if free >= needed || pa.reserved != 0 { return true; }
                        free = free.saturating_add(pa.blocks.len() as u32);
                        removed.push((key, pa.blocks.clone()));
                        false
                    });
                }
            }
            state.group_prealloc.retain(|_, entries| !entries.is_empty());
            (removed, free)
        };
        let groups: alloc::collections::BTreeSet<_> = removed.iter().map(|(key, _)| key.1).collect();
        self.invalidate_group_summaries(groups);
        Ok(free)
    }

    pub(super) fn free_removed_inode_prealloc(&self, _ino: u32,
        removed: Vec<Arc<super::inode::InodePrealloc>>) -> Result<u32, MountError> {
        let blocks: Vec<_> = removed.iter().flat_map(|pa| pa.unused_blocks()).collect();
        let groups: alloc::collections::BTreeSet<_> = blocks.iter()
            .map(|block| self.group_of_block(*block)).collect();
        self.invalidate_group_summaries(groups);
        Ok(blocks.len() as u32)
    }

    pub(crate) fn free_removed_group_prealloc(&self,
        removed: Vec<((usize, u32, u8), super::group::GroupPrealloc)>) -> Result<u32, MountError> {
        let count = removed.iter().map(|(_, pa)| pa.blocks.len() as u32).sum();
        let groups: alloc::collections::BTreeSet<_> = removed.iter().map(|(key, _)| key.1).collect();
        self.invalidate_group_summaries(groups);
        Ok(count)
    }
}
