//! Reclaim unused allocated preallocation owners.
use alloc::{sync::Arc, vec::Vec};
use crate::mount::{Mount, MountError};

impl Mount {
    /// Reclaim unused inode PAs in group order; retained allocation contexts
    /// keep their original allocated PA until lease release.
    /// # C: O(N_groups * N_PAs + released PA blocks)
    pub(crate) fn discard_inode_preallocations(&self, needed: u32) -> Result<u32, MountError> {
        if needed == 0 { return Ok(0); }
        let groups = self.group_count();
        let removed = {
            let mut state = self.state.lock();
            super::inode::prune(&mut state.inode_prealloc);
            let mut removed: Vec<(u32, Arc<super::inode::InodePrealloc>)> = Vec::new();
            let mut selected = 0u32;
            for group in 0..groups {
                if selected >= needed { break; }
                for (&ino, entries) in state.inode_prealloc.iter_mut() {
                    entries.retain(|pa| {
                        if selected >= needed || pa.leased()
                            || pa.blocks.first().map(|&b| self.group_of_block(b)) != Some(group) {
                            return true;
                        }
                        pa.close();
                        selected = selected.saturating_add(pa.unused_blocks().len() as u32);
                        removed.push((ino, Arc::clone(pa)));
                        false
                    });
                }
                state.inode_prealloc.retain(|_, entries| !entries.is_empty());
            }
            removed
        };
        let mut freed = 0u32;
        for (ino, pa) in removed {
            freed = freed.saturating_add(self.free_removed_inode_prealloc(ino, alloc::vec![pa])?);
        }
        Ok(freed)
    }
}
