//! Close preallocation admission and release only unleased reservation owners.
use alloc::{collections::BTreeSet, vec::Vec};
use crate::{Mount, MountError};

impl Mount {
    /// Close this inode's reservation admission; retained leases preserve the
    /// mask until their real allocation context retires. # C: O(N_inode_PAs)
    pub(crate) fn release_inode_prealloc(&self, ino: u32) -> Result<(), MountError> {
        let mut groups = BTreeSet::new();
        {
            let mut state = self.state.lock();
            if let Some(entries) = state.inode_prealloc.get_mut(&ino) {
                entries.retain(|pa| {
                    pa.close();
                    if pa.leased() { return true; }
                    if let Some(&block) = pa.blocks.first() { groups.insert(self.group_of_block(block)); }
                    false
                });
                if entries.is_empty() { state.inode_prealloc.remove(&ino); }
            }
        }
        self.invalidate_group_summaries(groups);
        Ok(())
    }

    /// Close all inode preallocation owners before final mount teardown. # C: O(N PAs)
    pub(crate) fn release_all_inode_prealloc(&self) -> Result<(), MountError> {
        let inos: Vec<_> = self.state.lock().inode_prealloc.keys().copied().collect();
        for ino in inos { self.release_inode_prealloc(ino)?; }
        Ok(())
    }

    /// Drop unleased locality reservations without editing bitmap bytes.
    /// # C: O(N_group_PAs)
    pub(crate) fn release_all_group_prealloc(&self) -> Result<(), MountError> {
        self.discard_group_preallocations(u32::MAX).map(|_| ())
    }

    /// Reclaim complete locality reservations in filesystem group order.
    /// Busy prefixes remain indexed throughout their actual bitmap claim.
    /// # C: O(N_groups * N_group_PAs)
    pub(crate) fn discard_group_preallocations(&self, needed: u32) -> Result<u32, MountError> {
        if needed == 0 { return Ok(0); }
        let mut changed = BTreeSet::new();
        let mut free = 0u32;
        {
            let mut state = self.state.lock();
            for group in 0..self.sb.group_count() {
                if free >= needed { break; }
                for (&(_, owner_group, _), entries) in state.group_prealloc.iter_mut() {
                    if owner_group != group { continue; }
                    entries.retain(|pa| {
                        if free >= needed || pa.reserved != 0 { return true; }
                        free = free.saturating_add(pa.blocks.len() as u32);
                        changed.insert(group);
                        false
                    });
                }
            }
            state.group_prealloc.retain(|_, entries| !entries.is_empty());
        }
        self.invalidate_group_summaries(changed);
        Ok(free)
    }
}
