use crate::{Mount, MountError};

impl Mount {
    /// Count blocks hidden by the canonical inode and locality PA indexes.
    /// # C: O(N PA blocks)
    pub fn prealloc_free_blocks(&self) -> u32 {
        let mut s = self.state.lock();
        super::inode::prune(&mut s.inode_prealloc);
        let inode = s.inode_prealloc.values().flat_map(|pas| pas.iter())
            .map(|pa| pa.unused_blocks().len() as u32).sum::<u32>();
        let group = s.group_prealloc.values().flat_map(|pas| pas.iter())
            .map(|pa| pa.blocks.len() as u32).sum::<u32>();
        inode.saturating_add(group)
    }

    /// Whether an in-memory PA can hide free blocks from a new allocation. # C: O(1)
    pub(crate) fn has_prealloc(&self) -> bool {
        let mut s = self.state.lock();
        super::inode::prune(&mut s.inode_prealloc);
        !s.inode_prealloc.is_empty() || !s.group_prealloc.is_empty()
    }

    /// Hide transaction-pending frees and in-core preallocations from scans.
    /// Linux's buddy owns the normalized PA; the disk bitmap owns only blocks
    /// consumed by an inode.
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
        for pa in s.inode_prealloc.values().flat_map(|entries| entries.iter()) {
            for block in pa.unused_blocks().into_iter().filter(|block| *block >= first && *block < end) {
                let bit = (block - first) / u64::from(self.sb.cluster_ratio);
                bitmap[bit as usize >> 3] |= 1 << (bit & 7);
            }
        }
        for pa in s.group_prealloc.values().flat_map(|entries| entries.iter()) {
            for &block in pa.blocks.iter().filter(|block| **block >= first && **block < end) {
                let bit = (block - first) / u64::from(self.sb.cluster_ratio);
                bitmap[bit as usize >> 3] |= 1 << (bit & 7);
            }
        }
    }

    /// Transfer an indexed in-core PA cluster to the durable bitmap. This is
    /// Linux's `ext4_mb_mark_diskspace_used()` boundary.
    /// # C: O(block_size)
    pub(crate) fn claim_prealloc_block(&self, phys: u64) -> Result<bool, MountError> {
        self.claim_prealloc_block_with_flags(phys, crate::balloc::reserve::ReserveFlags::DATA)
    }

    pub(crate) fn claim_prealloc_block_with_flags(&self, phys: u64, flags: crate::balloc::reserve::ReserveFlags)
        -> Result<bool, MountError> {
        let claim = |m: &Mount| m.claim_prealloc_block_inner(phys, flags);
        if self.current_handle() { self.run_journaled_joined(claim) }
        else { self.run_journaled(self.allocation_credits(1)?, claim) }
    }

    fn claim_prealloc_block_inner(&self, phys: u64, flags: crate::balloc::reserve::ReserveFlags)
        -> Result<bool, MountError> {
        let (group, cluster) = self.locate_allocation_cluster(phys)?;
        let first = super::super::group_first_block(&self.sb, group);
        let cluster_start = first + u64::from(cluster) * u64::from(self.sb.cluster_ratio);
        let cluster_end = (cluster_start + u64::from(self.sb.cluster_ratio)).min(
            first + u64::from(self.blocks_in_group(group)));
        let blocks = u32::try_from(cluster_end - cluster_start).map_err(|_| MountError::BadBlock)?;
        let _claim = self.claim_physical(blocks, flags)?;
        let lock = self.group_lock(group);
        // SAFETY: allocation-group ownership precedes the descriptor owner.
        let _group = unsafe { lock.lock() };
        // SAFETY: no spinlock is held while reading descriptor-backed metadata.
        let _gdt = unsafe { self.gdt_lock.lock() };
        let descriptors = self.read_gdt_bytes()?;
        let gd = crate::gdt::parse_descriptor(&descriptors, group, &self.sb)?;
        let mut bitmap = if crate::gdt::block_uninit(&descriptors, group, &self.sb) {
            super::super::init_block_bitmap_for_group(&self.sb, &descriptors, group)?
        } else {
            let bytes = self.read_metadata_block(gd.block_bitmap)?;
            if !crate::csum::verify_block_bitmap_csum_at(&self.sb, &descriptors, group, &bytes) {
                return Err(MountError::BadChecksum);
            }
            bytes
        };
        let assigned = bitmap[cluster as usize >> 3] & (1 << (cluster & 7)) != 0;
        if assigned { return Ok(false); }
        let pending = {
            let state = self.state.lock();
            (cluster_start..cluster_end).any(|block| state.pending_frees.contains(block))
        };
        if pending {
            return Ok(false);
        }
        bitmap[cluster as usize >> 3] |= 1 << (cluster & 7);
        let mut descriptors = descriptors;
        let mut gd = gd;
        gd.free_clusters_count = gd.free_clusters_count.checked_sub(1).ok_or(MountError::BadBlock)?;
        crate::gdt::write_descriptor_counters(&mut descriptors, group, &self.sb, &gd)?;
        crate::csum::set_block_bitmap_csum(&self.sb, &mut descriptors, group, &bitmap);
        crate::gdt::on_block_allocated(&mut descriptors, group, &self.sb);
        crate::csum::stamp_group_desc_csum(&self.sb, &mut descriptors, group);
        let bitmap_offset = gd.block_bitmap * u64::from(self.sb.block_size);
        self.publish_allocation(group, &descriptors, bitmap_offset, &bitmap,
            super::super::FreeCount::Blocks(-i64::from(blocks)), None)?;
        self.flush_pending_tx()?;
        self.update_group_summary(group, &bitmap);
        Ok(true)
    }
}
