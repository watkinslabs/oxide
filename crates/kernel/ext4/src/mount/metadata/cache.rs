//! Canonical metadata images and transaction-pinned clean-image reclamation.
use alloc::{sync::Arc, vec::Vec};
use crate::{Mount, MountError};
use crate::mount::MountState;
use crate::jbd2::StagedBlock;

pub(in crate::mount) const META_CACHE_MAX_BLOCKS: usize = 8192;

impl MountState {
    /// Borrow current bytes without copying the block. # C: O(log N)
    pub(crate) fn metadata_image(&self, lba: u64) -> Option<Arc<Vec<u8>>> {
        self.metadata_buffers.get(&lba).and_then(|entry| entry.current.clone())
    }

    /// Transaction membership excludes clean-image retirement. # C: O(log N)
    pub(crate) fn metadata_pinned(&self, lba: u64) -> bool {
        self.running_buffers.as_ref().is_some_and(|dirty| dirty.contains(&lba))
            || self.metadata_buffers.get(&lba).is_some_and(|entry| entry.checkpoint_refs != 0)
    }

    pub(super) fn classify_metadata(&mut self, lba: u64) {
        let pinned = self.metadata_pinned(lba);
        let Some(entry) = self.metadata_buffers.get_mut(&lba) else { return; };
        if let Some(ticket) = entry.clean_ticket.take() { self.metadata_order.remove(&(ticket, lba)); }
        if entry.current.is_some() && !pinned {
            let ticket = self.metadata_ticket;
            self.metadata_ticket = self.metadata_ticket.wrapping_add(1);
            entry.clean_ticket = Some(ticket);
            self.metadata_order.insert((ticket, lba));
        }
        while self.metadata_order.len() > META_CACHE_MAX_BLOCKS {
            let Some((_, oldest)) = self.metadata_order.pop_first() else { break; };
            self.retire_clean_image(oldest);
        }
    }

    pub(super) fn retire_clean_image(&mut self, lba: u64) {
        let entry = self.metadata_buffers.get_mut(&lba).expect("metadata reclaim index");
        entry.clean_ticket = None;
        entry.current = None;
        if entry.read.is_none() && Arc::strong_count(&entry.buffer) == 1 {
            self.metadata_buffers.remove(&lba);
        }
    }

    /// Invalidate one unowned home image. # C: O(log N)
    pub(crate) fn remove_clean_metadata(&mut self, lba: u64) {
        if self.metadata_pinned(lba) { return; }
        if let Some(entry) = self.metadata_buffers.get_mut(&lba) {
            if let Some(ticket) = entry.clean_ticket.take() { self.metadata_order.remove(&(ticket, lba)); }
            self.retire_clean_image(lba);
        }
    }

    /// Reclaim clean images, preserving active buffer identities. # C: O(N clean * log N)
    pub(crate) fn evict_clean_metadata(&mut self) {
        while let Some((_, lba)) = self.metadata_order.pop_first() {
            self.retire_clean_image(lba);
        }
    }

    /// Transfer sealed versions to checkpoint ownership. # C: O(N staged * log N)
    pub(crate) fn pin_checkpoint_metadata(&mut self, staged: &[StagedBlock]) {
        self.metadata_epoch = self.metadata_epoch.wrapping_add(1);
        for block in staged {
            let running = self.running_buffers.as_ref().is_some_and(|dirty| dirty.contains(&block.target_lba));
            let entry = self.metadata_buffers.entry(block.target_lba).or_default();
            if !running { entry.current = Some(Arc::new(block.data.clone())); }
            entry.checkpoint_refs += 1;
            self.classify_metadata(block.target_lba);
        }
    }

    /// Retire durable checkpoint membership, never newer images. # C: O(N staged * log N)
    pub(crate) fn release_checkpoint_metadata<'a>(&mut self, staged: impl IntoIterator<Item = &'a StagedBlock>) {
        for block in staged {
            let entry = self.metadata_buffers.get_mut(&block.target_lba).expect("checkpoint buffer owner");
            entry.checkpoint_refs = entry.checkpoint_refs.checked_sub(1).expect("checkpoint reference owner");
            self.classify_metadata(block.target_lba);
        }
    }

    /// Stop successful running ownership after checkpoint handoff. # C: O(N dirty * log N)
    pub(crate) fn finish_running_metadata(&mut self, keep_open: bool) {
        let dirty = self.running_buffers.take();
        self.running_forgets.clear();
        self.data_flush_pending = false;
        if keep_open { self.running_buffers = Some(alloc::collections::BTreeSet::new()); }
        for lba in dirty.into_iter().flatten() { self.classify_metadata(lba); }
    }
}

impl Mount {
    /// Freeze one sealed transaction for log/checkpoint I/O. # C: O(N dirty * block size)
    pub(crate) fn snapshot_running_metadata(&self) -> Result<Vec<StagedBlock>, MountError> {
        let state = self.state.lock();
        state.running_buffers.as_ref().into_iter().flatten().map(|&lba| {
            let bytes = state.metadata_image(lba).ok_or(MountError::BadBlock)?;
            Ok(StagedBlock { target_lba: lba, data: bytes.as_ref().clone() })
        }).collect()
    }

    /// Recovery owns exclusive admission before invalidating home images. # C: O(N clean * log N)
    pub(crate) fn invalidate_all_metadata_cache(&self) {
        let mut state = self.state.lock();
        state.metadata_epoch = state.metadata_epoch.wrapping_add(1);
        state.evict_clean_metadata();
    }

    /// Direct home publication has no checkpoint owner. Journalled callers
    /// already retain the canonical current image through transaction pins.
    /// # C: O(N staged * block size)
    pub(in crate::mount) fn publish_home_metadata(&self, staged: &[StagedBlock]) {
        let mut state = self.state.lock();
        state.metadata_epoch = state.metadata_epoch.wrapping_add(1);
        for block in staged {
            if !state.metadata_pinned(block.target_lba) {
                publish_metadata(&mut state, block.target_lba, Arc::new(block.data.clone()));
            }
        }
    }

    /// Invalidate unowned home images after direct data I/O. # C: O(N blocks * log N)
    pub(crate) fn invalidate_metadata_cache_range(&self, byte_off: u64, len: usize) {
        if len == 0 { return; }
        let bs = u64::from(self.sb.block_size);
        let first = byte_off / bs;
        let last = byte_off.saturating_add(len as u64).saturating_sub(1) / bs;
        let mut state = self.state.lock();
        state.metadata_epoch = state.metadata_epoch.wrapping_add(1);
        for lba in first..=last { state.remove_clean_metadata(lba); }
    }
}

/// Caller holds the mount state lock and has validated image freshness. # C: O(log N)
pub(in crate::mount) fn publish_metadata(state: &mut MountState, lba: u64, bytes: Arc<Vec<u8>>) {
    state.metadata_buffers.entry(lba).or_default().current = Some(bytes);
    state.classify_metadata(lba);
}
