//! The freeing transaction owns reuse exclusion and post-commit discard.
use crate::{Mount, MountError};

impl Mount {
    /// Retire freed ranges only after journal/home publication succeeds.
    /// Caller holds sealed update admission or the immediate transaction gate,
    /// so no allocator can reuse a range while its discard is in flight.
    /// # C: O(freed ranges + discard requests); one direct-mode barrier
    pub(crate) fn retire_committed_frees(&self) -> Result<bool, MountError> {
        if self.state.lock().pending_frees.0.is_empty() { return Ok(false); }
        let barrier = !self.has_data_journal() && self.behaviour().barrier;
        if barrier { self.dev.flush().map_err(|_| MountError::BlockIo)?; }
        let pending = core::mem::take(&mut self.state.lock().pending_frees);
        self.invalidate_group_summaries(pending.0.iter().flat_map(|(&start, &end)|
            self.group_of_block(start)..=self.group_of_block(end - 1)));
        if self.behaviour().discard && self.dev.supports_discard() {
            let device_bs = u64::from(self.dev.block_size());
            let fs_bs = u64::from(self.sb.block_size);
            if device_bs != 0 && fs_bs >= device_bs {
                let sectors = fs_bs / device_bs;
                for (mut start, end) in pending.0 {
                    while start < end {
                        let count = (end - start).min(u64::from(u32::MAX) / sectors);
                        if count == 0 { break; }
                        let mut request = block::BlockRequest::new_discard(start * sectors, (count * sectors) as u32);
                        // The allocation is already durable and free; a device
                        // trim failure does not turn it back into a live block.
                        let _ = self.dev.submit_sync(&mut request);
                        start += count;
                    }
                }
            }
        }
        if barrier {
            let generation = self.state.lock().committed_generation;
            self.mark_generation_barriered(generation);
        }
        Ok(barrier)
    }
}
