use crate::{Mount, MountError};

impl Mount {
    /// Whether an in-memory PA can hide free blocks from a new allocation. # C: O(1)
    pub(crate) fn has_prealloc(&self) -> bool {
        let mut s = self.state.lock();
        super::inode::prune(&mut s.inode_prealloc);
        !s.inode_prealloc.is_empty() || !s.group_prealloc.is_empty()
    }

    /// Hide preallocation and transaction-pending frees from allocator scans.
    /// The canonical bitmap retains its own allocation bits; these owners
    /// exclude ranges whose distinct lifetimes prohibit a new grant.
    pub(crate) fn mask_allocation_reservations(&self, group: u32, bitmap: &mut [u8]) {
        let first = crate::balloc::group_first_block(&self.sb, group);
        let mut s = self.state.lock();
        super::inode::prune(&mut s.inode_prealloc);
        let end = first + u64::from(self.blocks_in_group(group));
        for range in s.pending_frees.iter_overlaps(first..end) {
            for block in range.start.max(first)..range.end.min(end) {
                let bit = block - first;
                bitmap[bit as usize >> 3] |= 1 << (bit & 7);
            }
        }
        for pas in s.inode_prealloc.values() {
            for pa in pas {
                if pa.blocks.first().map(|&block| self.group_of_block(block)) != Some(group) { continue; }
                for (&block, used) in pa.blocks.iter().zip(&pa.used) {
                    if used.load(core::sync::atomic::Ordering::Acquire) { continue; }
                    if let Some(bit) = block.checked_sub(first) {
                        if bit < u64::from(self.blocks_in_group(group)) {
                            bitmap[bit as usize >> 3] |= 1 << (bit & 7);
                        }
                    }
                }
            }
        }
        for ((_, pa_group, _), pas) in &s.group_prealloc {
            if *pa_group != group { continue; }
            for pa in pas {
                for &block in &pa.blocks {
                    if let Some(bit) = block.checked_sub(first) {
                        if bit < u64::from(self.blocks_in_group(group)) {
                            bitmap[bit as usize >> 3] |= 1 << (bit & 7);
                        }
                    }
                }
            }
        }
    }

    /// Convert one in-memory inode or locality PA block into a durable
    /// allocation.
    ///
    /// `Ok(false)` means the reservation is stale -- the on-disk bitmap already
    /// calls that block used, so the PA and the bitmap disagree. The caller
    /// must drop the reservation and allocate normally. The reference does the
    /// same: a preallocation whose blocks are gone is discarded, never treated
    /// as the volume being full. Answering `NoSpace` here reached a writing
    /// process as an I/O error on a filesystem with gigabytes free.
    /// # C: O(block_size)
    pub(crate) fn claim_prealloc_block(&self, phys: u64) -> Result<bool, MountError> {
        self.claim_prealloc_block_with_flags(phys, crate::balloc::reserve::ReserveFlags::DATA)
    }

    pub(crate) fn claim_prealloc_block_with_flags(&self, phys: u64, flags: crate::balloc::reserve::ReserveFlags)
        -> Result<bool, MountError> {
        let mut plan = crate::mount::budgets::CreditPlan::new(self);
        plan.add_block_groups([self.group_of_block(phys)])?;
        self.run_journaled(plan.finish()?, |m| {
            let _claim = m.claim_physical(1, flags)?;
            m.set_assigned_blocks(phys, 1, true)
        }).map(|new| new != 0)
    }
}
