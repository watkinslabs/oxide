use alloc::vec::Vec;
use crate::Mount;
use crate::jbd2::StagedBlock;

impl Mount {
    /// Drop clean metadata published before journal replay changed home blocks.
    /// Replay writes the device directly, so retaining those buffers would let
    /// post-recovery quota/inode reads observe pre-crash bytes.
    pub(crate) fn invalidate_all_metadata_cache(&self) {
        let mut state = self.state.lock();
        state.metadata_epoch = state.metadata_epoch.wrapping_add(1);
        state.metadata_cache.clear();
        state.metadata_order.clear();
    }

    /// Publish checkpointed metadata into the clean buffer cache. The running
    /// transaction's shadow remains the only source for uncheckpointed bytes.
    /// # C: O(N staged blocks)
    #[inline(never)]
    pub(in crate::mount) fn cache_committed(&self, staged: &[StagedBlock]) {
        let mut s = self.state.lock();
        s.metadata_epoch = s.metadata_epoch.wrapping_add(1);
        for block in staged {
            let buf = alloc::sync::Arc::new(block.data.clone());
            publish_metadata(&mut s, block.target_lba, buf);
        }
    }

    /// A direct data write has replaced these on-disk bytes without going
    /// through `metadata_write`; discard any clean buffer that aliases them.
    /// The next metadata reader must observe the write, not a stale cache line.
    /// # C: O(N affected fs blocks)
    pub(crate) fn invalidate_metadata_cache_range(&self, byte_off: u64, len: usize) {
        if len == 0 { return; }
        let bs = self.sb.block_size as u64;
        let first = byte_off / bs;
        let last = byte_off.saturating_add(len as u64).saturating_sub(1) / bs;
        let mut state = self.state.lock();
        state.metadata_epoch = state.metadata_epoch.wrapping_add(1);
        for lba in first..=last {
            if state.metadata_cache.remove(&lba).is_some() {
                state.metadata_order.retain(|held| *held != lba);
            }
        }
    }
}

/// Cap on clean metadata buffers held at once. Bounded so a streaming
/// metadata workload cannot pin unlimited memory.
const META_CACHE_MAX_BLOCKS: usize = 8192;

/// Publish one clean metadata buffer, retiring the oldest when the cache is
/// full. A full cache used to be emptied outright, which discarded the inode
/// table and extent blocks the running workload was reading and sent every
/// subsequent reader back to the device.
/// # C: O(log N) amortised
pub(in crate::mount) fn publish_metadata(state: &mut crate::MountState, lba: u64, buf: alloc::sync::Arc<Vec<u8>>) {
    if state.metadata_cache.insert(lba, buf).is_none() {
        state.metadata_order.push_back(lba);
    }
    while state.metadata_cache.len() > META_CACHE_MAX_BLOCKS {
        match state.metadata_order.pop_front() {
            Some(oldest) => { state.metadata_cache.remove(&oldest); }
            None => break,
        }
    }
}
