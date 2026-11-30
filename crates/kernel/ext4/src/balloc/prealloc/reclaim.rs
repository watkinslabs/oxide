//! Reclaim reservation owners without changing canonical bitmap bytes.
use alloc::collections::BTreeSet;
use core::sync::atomic::Ordering;
use crate::mount::{Mount, MountError};

impl Mount {
    /// Reclaim unused inode PAs in group order; retained allocation contexts
    /// keep their original PA and bitmap mask until lease release.
    /// # C: O(N_groups * N_PAs + released PA blocks)
    pub(crate) fn discard_inode_preallocations(&self, needed: u32) -> Result<u32, MountError> {
        if needed == 0 { return Ok(0); }
        let mut changed = BTreeSet::new();
        let mut free = 0u32;
        {
            let mut state = self.state.lock();
            super::inode::prune(&mut state.inode_prealloc);
            for group in 0..self.sb.group_count() {
                if free >= needed { break; }
                for entries in state.inode_prealloc.values_mut() {
                    entries.retain(|pa| {
                        if free >= needed || pa.leased() || pa.blocks.first().map(|&b| self.group_of_block(b)) != Some(group) {
                            return true;
                        }
                        pa.close();
                        free = free.saturating_add(pa.used.iter().filter(|bit| !bit.load(Ordering::Acquire)).count() as u32);
                        changed.insert(group);
                        false
                    });
                }
                state.inode_prealloc.retain(|_, entries| !entries.is_empty());
            }
        }
        self.invalidate_group_summaries(changed);
        Ok(free)
    }
}
