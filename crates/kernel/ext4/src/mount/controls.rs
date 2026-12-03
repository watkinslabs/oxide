//! Live per-mount owners exposed through filesystem controls and reports.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use crate::Mount;

fn default_mb_group_prealloc(cluster_ratio: u32, stripe: u32) -> u32 {
    let ratio = cluster_ratio.max(1);
    let base = (512 / ratio).max(32);
    let stripe_clusters = stripe.div_ceil(ratio);
    if stripe > 1 {
        base.div_ceil(stripe_clusters).saturating_mul(stripe_clusters)
    } else { base }
}

pub(crate) struct AllocatorControls {
    inode_goal: AtomicU32,
    extent_max_zeroout_kb: AtomicU32,
    mb_group_prealloc: AtomicU32,
    mb_stream_req: AtomicU32,
    mb_max_to_scan: AtomicU32,
    mb_min_to_scan: AtomicU32,
    mb_order2_req: AtomicU32,
    mb_best_avail_max_trim_order: AtomicU32,
    mb_max_linear_groups: AtomicU32,
    mb_stats: AtomicU32,
    mb_stat_requests: AtomicU64,
    mb_stat_successes: AtomicU64,
    mb_stat_allocated: AtomicU64,
    mb_stat_groups: AtomicU64,
    mb_prefetch: AtomicU32,
    mb_prefetch_limit: AtomicU32,
    last_trim_minblks: AtomicU64,
}

impl AllocatorControls {
    pub(crate) fn new(cluster_ratio: u32, stripe: u32, groups: u32) -> Self {
        let prefetch = groups.min(32);
        Self { inode_goal: AtomicU32::new(0), extent_max_zeroout_kb: AtomicU32::new(32),
            mb_group_prealloc: AtomicU32::new(default_mb_group_prealloc(cluster_ratio, stripe)),
            mb_stream_req: AtomicU32::new(16), mb_max_to_scan: AtomicU32::new(200),
            mb_min_to_scan: AtomicU32::new(10), mb_order2_req: AtomicU32::new(2),
            mb_best_avail_max_trim_order: AtomicU32::new(3),
            mb_max_linear_groups: AtomicU32::new(0), mb_stats: AtomicU32::new(0),
            mb_stat_requests: AtomicU64::new(0), mb_stat_successes: AtomicU64::new(0),
            mb_stat_allocated: AtomicU64::new(0), mb_stat_groups: AtomicU64::new(0),
            mb_prefetch: AtomicU32::new(prefetch),
            mb_prefetch_limit: AtomicU32::new(groups.min(prefetch.saturating_mul(4))),
            last_trim_minblks: AtomicU64::new(0) }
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

    /// Locality-group preallocation target, in filesystem clusters. # C: O(1)
    pub fn mb_group_prealloc(&self) -> u32 {
        self.allocator_controls.mb_group_prealloc.load(Ordering::Relaxed)
    }

    /// Locality-group preallocation target, converted to filesystem blocks. # C: O(1)
    pub(crate) fn mb_group_prealloc_blocks(&self) -> u32 {
        self.mb_group_prealloc().saturating_mul(self.sb.cluster_ratio)
    }

    /// Replace the locality-group preallocation target. # C: O(1)
    pub fn set_mb_group_prealloc(&self, value: u32) -> vfs::KResult<()> {
        if value > self.sb.clusters_per_group { return Err(vfs::VfsError::Einval); }
        self.allocator_controls.mb_group_prealloc.store(value, Ordering::Relaxed);
        Ok(())
    }

    /// Largest resulting file, in blocks, eligible for locality-group preallocation. # C: O(1)
    pub fn mb_stream_req(&self) -> u32 {
        self.allocator_controls.mb_stream_req.load(Ordering::Relaxed)
    }

    /// Replace the live locality-group file-size threshold. # C: O(1)
    pub fn set_mb_stream_req(&self, value: u32) {
        self.allocator_controls.mb_stream_req.store(value, Ordering::Relaxed);
    }

    /// Maximum free extents sampled before an unsatisfied scan stops. # C: O(1)
    pub fn mb_max_to_scan(&self) -> u32 {
        self.allocator_controls.mb_max_to_scan.load(Ordering::Relaxed)
    }

    /// Replace the live unsatisfied allocation scan limit. # C: O(1)
    pub fn set_mb_max_to_scan(&self, value: u32) {
        self.allocator_controls.mb_max_to_scan.store(value, Ordering::Relaxed);
    }

    /// Minimum free extents sampled before a satisfied best-fit scan stops. # C: O(1)
    pub fn mb_min_to_scan(&self) -> u32 {
        self.allocator_controls.mb_min_to_scan.load(Ordering::Relaxed)
    }

    /// Replace the live satisfied allocation scan limit. # C: O(1)
    pub fn set_mb_min_to_scan(&self, value: u32) {
        self.allocator_controls.mb_min_to_scan.store(value, Ordering::Relaxed);
    }

    /// Minimum `fls(request_clusters)` eligible for the power-of-two buddy criterion. # C: O(1)
    pub fn mb_order2_req(&self) -> u32 {
        self.allocator_controls.mb_order2_req.load(Ordering::Relaxed)
    }

    /// Replace the live power-of-two buddy threshold. # C: O(1)
    pub fn set_mb_order2_req(&self, value: u32) {
        self.allocator_controls.mb_order2_req.store(value, Ordering::Relaxed);
    }

    /// Maximum order reduction used by the best-available indexed criterion. # C: O(1)
    pub fn mb_best_avail_max_trim_order(&self) -> u32 {
        self.allocator_controls.mb_best_avail_max_trim_order.load(Ordering::Relaxed)
    }

    /// Replace the live best-available scan-goal reduction ceiling. # C: O(1)
    pub fn set_mb_best_avail_max_trim_order(&self, value: u32) -> vfs::KResult<()> {
        if value > 64 { return Err(vfs::VfsError::Einval); }
        self.allocator_controls.mb_best_avail_max_trim_order.store(value, Ordering::Relaxed);
        Ok(())
    }

    /// Adjacent groups inspected before optimized allocator indexes. # C: O(1)
    pub fn mb_max_linear_groups(&self) -> u32 {
        self.allocator_controls.mb_max_linear_groups.load(Ordering::Relaxed)
    }

    /// Replace the live optimized-scan locality prefix. # C: O(1)
    pub fn set_mb_max_linear_groups(&self, value: u32) {
        self.allocator_controls.mb_max_linear_groups.store(value, Ordering::Relaxed);
    }

    /// Whether multiblock allocator statistics are collected. # C: O(1)
    pub fn mb_stats(&self) -> u32 {
        self.allocator_controls.mb_stats.load(Ordering::Relaxed)
    }

    /// Enable or disable live allocator statistics without resetting them. # C: O(1)
    pub fn set_mb_stats(&self, value: u32) {
        self.allocator_controls.mb_stats.store(value, Ordering::Relaxed);
    }

    /// Allocation bitmaps loaded in one prefetch batch. # C: O(1)
    pub fn mb_prefetch(&self) -> u32 {
        self.allocator_controls.mb_prefetch.load(Ordering::Relaxed)
    }

    /// Replace the live bitmap-prefetch batch size. # C: O(1)
    pub fn set_mb_prefetch(&self, value: u32) {
        self.allocator_controls.mb_prefetch.store(value, Ordering::Relaxed);
    }

    /// Maximum bitmap reads initiated by one allocator request. # C: O(1)
    pub fn mb_prefetch_limit(&self) -> u32 {
        self.allocator_controls.mb_prefetch_limit.load(Ordering::Relaxed)
    }

    /// Replace the live per-request bitmap-prefetch ceiling. # C: O(1)
    pub fn set_mb_prefetch_limit(&self, value: u32) {
        self.allocator_controls.mb_prefetch_limit.store(value, Ordering::Relaxed);
    }

    /// Minimum cluster count completed by the last successful FITRIM. # C: O(1)
    pub fn last_trim_minblks(&self) -> u64 {
        self.allocator_controls.last_trim_minblks.load(Ordering::Relaxed)
    }

    /// Replace the live FITRIM rescan threshold. # C: O(1)
    pub fn set_last_trim_minblks(&self, value: u64) {
        self.allocator_controls.last_trim_minblks.store(value, Ordering::Relaxed);
    }

    /// Record one nonempty allocator request when statistics are enabled. # C: O(1)
    pub(crate) fn record_mb_request(&self) {
        if self.mb_stats() != 0 {
            self.allocator_controls.mb_stat_requests.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Record one group whose canonical bitmap was considered. # C: O(1)
    pub(crate) fn record_mb_group(&self) {
        if self.mb_stats() != 0 {
            self.allocator_controls.mb_stat_groups.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Record newly allocated filesystem blocks. # C: O(1)
    pub(crate) fn record_mb_blocks(&self, allocated: u32) {
        if self.mb_stats() == 0 { return; }
        self.allocator_controls.mb_stat_allocated.fetch_add(u64::from(allocated), Ordering::Relaxed);
    }

    /// Record a request that received its complete requested length. # C: O(1)
    pub(crate) fn record_mb_success(&self) {
        if self.mb_stats() != 0 {
            self.allocator_controls.mb_stat_successes.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Current allocator counters in Linux report order. # C: O(1)
    #[cfg(test)]
    pub(crate) fn mb_stats_snapshot(&self) -> (u64, u64, u64, u64) {
        (self.allocator_controls.mb_stat_requests.load(Ordering::Relaxed),
         self.allocator_controls.mb_stat_successes.load(Ordering::Relaxed),
         self.allocator_controls.mb_stat_allocated.load(Ordering::Relaxed),
         self.allocator_controls.mb_stat_groups.load(Ordering::Relaxed))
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

#[cfg(test)]
mod tests {
    use super::default_mb_group_prealloc;

    #[test]
    fn group_preallocation_default_uses_clusters_and_stripes() {
        assert_eq!(default_mb_group_prealloc(1, 0), 512);
        assert_eq!(default_mb_group_prealloc(8, 0), 64);
        assert_eq!(default_mb_group_prealloc(64, 0), 32);
        assert_eq!(default_mb_group_prealloc(1, 768), 768);
        assert_eq!(default_mb_group_prealloc(8, 768), 96);
    }
}
