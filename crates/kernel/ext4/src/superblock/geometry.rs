//! Canonical ext4 block/cluster/group geometry conversions.

use alloc::vec::Vec;

use super::{INCOMPAT_META_BG, RO_COMPAT_BIGALLOC, SUPERBLOCK_OFFSET, Superblock, SuperblockError};

impl Superblock {
    /// Validate complete mount geometry against the backing device. # C: O(1)
    pub(crate) fn validate_mount_geometry(&self, device_blocks: u64, device_block_size: u32)
        -> Result<(), SuperblockError>
    {
        let inodes_per_block = self.block_size / u32::from(self.inode_size);
        if self.blocks_per_group == 0 || self.clusters_per_group == 0
            || u32::from(self.reserved_gdt_blocks) > self.block_size / 4
            || self.blocks_count() <= u64::from(self.first_data_block)
            || (self.block_size == 1024 && self.first_data_block == 0 && self.cluster_ratio == 1)
            || inodes_per_block == 0 || self.inodes_per_group < inodes_per_block
            || self.inodes_per_group > self.block_size.saturating_mul(8)
            || self.inodes_per_group % inodes_per_block != 0
        {
            return Err(SuperblockError::BadFilesystemGeometry);
        }
        let groups = (self.blocks_count() - u64::from(self.first_data_block))
            .div_ceil(u64::from(self.blocks_per_group));
        if groups > u64::from(u32::MAX)
            || groups.checked_mul(u64::from(self.inodes_per_group)) != Some(u64::from(self.inodes_count))
        {
            return Err(SuperblockError::BadFilesystemGeometry);
        }
        let bytes = device_blocks.checked_mul(u64::from(device_block_size))
            .ok_or(SuperblockError::BadFilesystemGeometry)?;
        let filesystem_bytes = self.blocks_count().checked_mul(u64::from(self.block_size))
            .ok_or(SuperblockError::BadFilesystemGeometry)?;
        if bytes != 0 && filesystem_bytes > bytes {
            return Err(SuperblockError::BadFilesystemGeometry);
        }
        Ok(())
    }

    /// Number of block groups, derived from blocks_count + blocks_per_group.
    /// # C: O(1)
    pub fn group_count(&self) -> u32 {
        if self.blocks_per_group == 0 { return 0; }
        self.blocks_count().saturating_sub(u64::from(self.first_data_block))
            .div_ceil(u64::from(self.blocks_per_group)) as u32
    }

    /// Byte offsets of every superblock copy, including a nonstandard copy
    /// selected by `sb=`. Linux updates the selected primary and walks group
    /// zero plus every sparse backup; sorting also gives the metadata writer a
    /// stable lock order. # C: O(groups × log(groups))
    pub(crate) fn superblock_copy_offsets(&self, selected: u64) -> Vec<u64> {
        let mut offsets = Vec::new();
        offsets.push(selected);
        for group in 0..self.group_count() {
            if !self.group_has_super(group) { continue; }
            let offset = if group == 0 {
                SUPERBLOCK_OFFSET
            } else {
                let block = u64::from(self.first_data_block)
                    + u64::from(group) * u64::from(self.blocks_per_group);
                block.saturating_mul(u64::from(self.block_size))
            };
            offsets.push(offset);
        }
        offsets.sort_unstable();
        offsets.dedup();
        offsets
    }

    /// Whether allocation bitmaps and descriptor free counts use clusters.
    /// # C: O(1)
    pub fn has_bigalloc(&self) -> bool {
        self.feature_ro_compat & RO_COMPAT_BIGALLOC != 0
    }

    /// Linux `EXT4_B2C`: containing allocation cluster for a block number.
    /// # C: O(1)
    pub fn block_to_cluster(&self, block: u64) -> u64 {
        block >> self.cluster_ratio.trailing_zeros()
    }

    /// Linux `EXT4_C2B`: first filesystem block in an allocation cluster.
    /// # C: O(1)
    pub fn cluster_to_block(&self, cluster: u64) -> u64 {
        cluster << self.cluster_ratio.trailing_zeros()
    }

    /// Linux `EXT4_NUM_B2C`: clusters covering `blocks` blocks.
    /// # C: O(1)
    pub fn blocks_to_clusters_ceil(&self, blocks: u64) -> u64 {
        blocks.div_ceil(u64::from(self.cluster_ratio))
    }

    /// Offset of a block within its allocation cluster. # C: O(1)
    pub fn block_cluster_offset(&self, block: u64) -> u32 {
        (block as u32) & (self.cluster_ratio - 1)
    }

    /// First block of the allocation cluster containing `block`. # C: O(1)
    pub fn cluster_start_block(&self, block: u64) -> u64 {
        block & !u64::from(self.cluster_ratio - 1)
    }

    /// Allocation clusters required for a block request beginning `offset`
    /// blocks into a cluster. This is Linux's `EXT4_NUM_B2C(offset + len)`
    /// request normalization. # C: O(1)
    pub fn request_clusters(&self, offset: u32, blocks: u32) -> Option<u32> {
        if offset >= self.cluster_ratio { return None; }
        offset.checked_add(blocks)
            .map(|span| span.div_ceil(self.cluster_ratio))
    }

    /// Usable requested blocks in a cluster grant after its leading logical
    /// offset. # C: O(1)
    pub fn blocks_in_cluster_grant(&self, offset: u32, clusters: u32) -> Option<u32> {
        if offset >= self.cluster_ratio { return None; }
        clusters.checked_mul(self.cluster_ratio)?.checked_sub(offset)
    }

    /// Number of allocation clusters represented by one group's bitmap.
    /// The last group may be partial. # C: O(1)
    pub fn clusters_in_group(&self, group: u32) -> u32 {
        let first = u64::from(self.first_data_block)
            + u64::from(group) * u64::from(self.blocks_per_group);
        let blocks = self.blocks_count().saturating_sub(first)
            .min(u64::from(self.blocks_per_group));
        self.blocks_to_clusters_ceil(blocks) as u32
    }

    /// ext4_calculate_overhead, excluding the internal journal. Metadata is
    /// counted in filesystem blocks; BIGALLOC admission converts this result
    /// only after cluster-aware allocation ownership is enabled.
    /// # C: O(groups × log(groups))
    pub(crate) fn group_metadata_overhead(&self) -> u64 {
        let groups = self.group_count();
        let per_block = self.block_size / u32::from(self.desc_size);
        let meta = self.feature_incompat & INCOMPAT_META_BG != 0;
        let copies = if meta { self.first_meta_bg } else { groups.div_ceil(per_block) };
        let table = (u64::from(self.inodes_per_group) * u64::from(self.inode_size))
            .div_ceil(u64::from(self.block_size));
        let mut overhead = u64::from(self.first_data_block) + u64::from(groups) * (table + 2);
        for group in 0..groups {
            let has_super = self.group_has_super(group);
            if has_super { overhead += 1 + u64::from(self.reserved_gdt_blocks); }
            if meta && group / per_block >= self.first_meta_bg {
                let position = group % per_block;
                overhead += u64::from(position <= 1 || position == per_block - 1);
            } else if has_super {
                overhead += u64::from(copies);
            }
        }
        overhead
    }

    /// `i_blocks` sectors charged by one filesystem block. # C: O(1)
    pub fn sectors_per_block(&self) -> u32 {
        self.block_size / crate::layout::I_BLOCKS_SECTOR_BYTES
    }

    /// `i_blocks` sectors charged by one allocation cluster. # C: O(1)
    pub fn sectors_per_cluster(&self) -> u64 {
        u64::from(self.cluster_ratio) * u64::from(self.sectors_per_block())
    }

    /// `i_blocks` sectors covering `bytes`, rounded to allocation clusters. # C: O(1)
    pub fn cluster_sectors_for_bytes(&self, bytes: u64) -> Option<u64> {
        let size = u64::from(self.cluster_size);
        let clusters = bytes.checked_add(size - 1)? / size;
        clusters.checked_mul(self.sectors_per_cluster())
    }
}
