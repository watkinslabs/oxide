//! Live per-mount owners exposed through filesystem controls and reports.

use core::sync::atomic::{AtomicU32, Ordering};

use crate::Mount;

pub(crate) struct AllocatorControls {
    inode_goal: AtomicU32,
    extent_max_zeroout_kb: AtomicU32,
}

impl Default for AllocatorControls {
    fn default() -> Self {
        Self { inode_goal: AtomicU32::new(0), extent_max_zeroout_kb: AtomicU32::new(32) }
    }
}

impl Mount {
    /// Preferred inode number for the next inode allocation, or zero for placement policy. # C: O(1)
    pub fn inode_goal(&self) -> u32 {
        self.allocator_controls.inode_goal.load(Ordering::Relaxed)
    }

    /// Replace the preferred inode number used by inode allocation. # C: O(1)
    pub fn set_inode_goal(&self, value: u32) {
        self.allocator_controls.inode_goal.store(value, Ordering::Relaxed);
    }

    /// Maximum extent size zeroed instead of split, in kibibytes. # C: O(1)
    pub fn extent_max_zeroout_kb(&self) -> u32 {
        self.allocator_controls.extent_max_zeroout_kb.load(Ordering::Relaxed)
    }

    /// Replace the live extent zeroout ceiling. # C: O(1)
    pub fn set_extent_max_zeroout_kb(&self, value: u32) {
        self.allocator_controls.extent_max_zeroout_kb.store(value, Ordering::Relaxed);
    }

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

    /// Decide whether an exhausted allocator scan may make another recovery pass. # C: O(1)
    pub(crate) fn should_retry_allocation(&self, retries: u8) -> bool {
        if retries < 3 {
            return true;
        }
        self.sra_exceeded_retry_limit.fetch_add(1, Ordering::Relaxed);
        false
    }

    /// Allocation requests that crossed the recovery retry ceiling. # C: O(1)
    pub fn sra_exceeded_retry_limit(&self) -> u64 {
        self.sra_exceeded_retry_limit.load(Ordering::Relaxed)
    }

    /// Persistent task that owns periodic journal commits. # C: O(1)
    pub fn journal_task_id(&self) -> Option<u32> {
        self.has_data_journal().then(block::pagecache::flusher_task_id).flatten()
    }
}
