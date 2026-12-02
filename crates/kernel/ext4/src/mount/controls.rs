//! Live per-mount owners exposed through filesystem controls and reports.

use core::sync::atomic::Ordering;

use crate::Mount;

impl Mount {
    /// Replace the live inode-table readahead window. # C: O(1)
    pub fn set_inode_readahead_blks(&self, value: u32) -> vfs::KResult<()> {
        if value != 0 && (value > (1u32 << 30) || !value.is_power_of_two()) {
            return Err(vfs::VfsError::Einval);
        }
        self.opts.lock().behaviour.inode_readahead_blks = value;
        Ok(())
    }

    /// Current emergency metadata reserve, in filesystem clusters. # C: O(1)
    pub fn reserved_clusters(&self) -> u64 {
        self.reserved_clusters.load(Ordering::Acquire)
    }

    /// Replace the emergency metadata reserve. # C: O(1)
    pub fn set_reserved_clusters(&self, value: u64) -> vfs::KResult<()> {
        let clusters = self.sb.blocks_count() / u64::from(self.sb.cluster_ratio);
        if value >= clusters { return Err(vfs::VfsError::Einval); }
        self.reserved_clusters.store(value, Ordering::Release);
        Ok(())
    }

    /// Logical blocks currently reserved for delayed allocation. # C: O(1)
    pub fn delayed_allocation_blocks(&self) -> u64 {
        self.delayed_blocks.load(Ordering::Acquire)
    }
}
