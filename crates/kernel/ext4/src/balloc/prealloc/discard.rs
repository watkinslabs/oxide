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

    /// Free unleased locality reservations from the canonical bitmap.
    /// # C: O(N_group_PAs)
    pub(crate) fn release_all_group_prealloc(&self) -> Result<(), MountError> {
        self.discard_group_preallocations(u32::MAX).map(|_| ())
    }

    /// Reclaim complete locality reservations in filesystem group order.
    /// Busy prefixes remain indexed throughout their actual bitmap claim.
    /// # C: O(N_groups * N_group_PAs)
    pub(crate) fn discard_group_preallocations(&self, needed: u32) -> Result<u32, MountError> {
        if needed == 0 { return Ok(0); }
        let (removed, free) = {
            let mut state = self.state.lock();
            let mut removed = Vec::new();
            let mut free = 0u32;
            for group in 0..self.sb.group_count() {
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
        let blocks: Vec<_> = removed.iter().flat_map(|(_, blocks)| blocks.iter().copied()).collect();
        if let Err(error) = self.free_blocks_with_metadata(&blocks, &[]) {
            let mut state = self.state.lock();
            for (key, blocks) in removed {
                state.group_prealloc.entry(key).or_default()
                    .push(super::group::GroupPrealloc { blocks, reserved: 0 });
            }
            return Err(error);
        }
        Ok(free)
    }

    pub(super) fn free_removed_inode_prealloc(&self, ino: u32,
        removed: Vec<Arc<super::inode::InodePrealloc>>) -> Result<u32, MountError> {
        let blocks: Vec<_> = removed.iter().flat_map(|pa| pa.unused_blocks()).collect();
        if blocks.is_empty() { return Ok(0); }
        if let Err(error) = self.free_blocks_with_metadata(&blocks, &[]) {
            self.state.lock().inode_prealloc.entry(ino).or_default().extend(removed);
            return Err(error);
        }
        Ok(blocks.len() as u32)
    }

    pub(crate) fn free_removed_group_prealloc(&self,
        removed: Vec<((usize, u32, u8), super::group::GroupPrealloc)>) -> Result<u32, MountError> {
        let blocks: Vec<_> = removed.iter().flat_map(|(_, pa)| pa.blocks.iter().copied()).collect();
        if blocks.is_empty() { return Ok(0); }
        if let Err(error) = self.free_blocks_with_metadata(&blocks, &[]) {
            let mut state = self.state.lock();
            for (key, pa) in removed { state.group_prealloc.entry(key).or_default().push(pa); }
            return Err(error);
        }
        Ok(blocks.len() as u32)
    }
}
