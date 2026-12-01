use crate::{Mount, MountError};

impl Mount {
    /// Whether an in-memory PA can hide free blocks from a new allocation. # C: O(1)
    pub(crate) fn has_prealloc(&self) -> bool {
        let mut s = self.state.lock();
        super::inode::prune(&mut s.inode_prealloc);
        !s.inode_prealloc.is_empty() || !s.group_prealloc.is_empty()
    }

    /// Hide transaction-pending frees from allocator scans. Preallocations are
    /// already allocated in the canonical bitmap, as in Linux mballoc.
    pub(crate) fn mask_allocation_reservations(&self, group: u32, bitmap: &mut [u8]) {
        let first = crate::balloc::group_first_block(&self.sb, group);
        let mut s = self.state.lock();
        super::inode::prune(&mut s.inode_prealloc);
        let end = first + u64::from(self.blocks_in_group(group));
        for range in s.pending_frees.iter_overlaps(first..end) {
            for block in range.start.max(first)..range.end.min(end) {
                let bit = (block - first) / u64::from(self.sb.cluster_ratio);
                bitmap[bit as usize >> 3] |= 1 << (bit & 7);
            }
        }
    }

    /// Verify that an indexed PA still owns its already-allocated cluster.
    /// Claim transfers in-memory ownership to the extent; it never edits the
    /// allocation bitmap or counters a second time.
    /// # C: O(block_size)
    pub(crate) fn claim_prealloc_block(&self, phys: u64) -> Result<bool, MountError> {
        self.claim_prealloc_block_with_flags(phys, crate::balloc::reserve::ReserveFlags::DATA)
    }

    pub(crate) fn claim_prealloc_block_with_flags(&self, phys: u64, _flags: crate::balloc::reserve::ReserveFlags)
        -> Result<bool, MountError> {
        let (group, cluster) = self.locate_allocation_cluster(phys)?;
        let lock = self.group_lock(group);
        // SAFETY: allocation-group ownership precedes the descriptor owner.
        let _group = unsafe { lock.lock() };
        // SAFETY: no spinlock is held while reading descriptor-backed metadata.
        let _gdt = unsafe { self.gdt_lock.lock() };
        let descriptors = self.read_gdt_bytes()?;
        let gd = crate::gdt::parse_descriptor(&descriptors, group, &self.sb)?;
        let bitmap = if crate::gdt::block_uninit(&descriptors, group, &self.sb) {
            super::super::init_block_bitmap_for_group(&self.sb, &descriptors, group)?
        } else {
            let bytes = self.read_metadata_block(gd.block_bitmap)?;
            if !crate::csum::verify_block_bitmap_csum_at(&self.sb, &descriptors, group, &bytes) {
                return Err(MountError::BadChecksum);
            }
            bytes
        };
        let assigned = bitmap[cluster as usize >> 3] & (1 << (cluster & 7)) != 0;
        let cluster_start = super::super::group_first_block(&self.sb, group)
            + u64::from(cluster) * u64::from(self.sb.cluster_ratio);
        let cluster_end = (cluster_start + u64::from(self.sb.cluster_ratio)).min(
            super::super::group_first_block(&self.sb, group) + u64::from(self.blocks_in_group(group)));
        let state = self.state.lock();
        let pending = (cluster_start..cluster_end).any(|block| state.pending_frees.contains(block));
        Ok(assigned && !pending)
    }
}
