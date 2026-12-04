use alloc::vec::Vec;
use crate::{gdt, Mount, MountError, Superblock};
use super::scan;

impl Mount {
    /// Snapshot the allocator-visible bitmap under its canonical group and
    /// descriptor owners. In-core reservations are marked allocated exactly
    /// as the mballoc buddy presents them to allocation queries.
    /// # C: O(GDT blocks + block-size + live reservations)
    pub(crate) fn allocation_bitmap_snapshot(&self, group: u32) -> Result<Vec<u8>, MountError> {
        self.with_verified_block_bitmap(group, b"block-bitmap-snapshot", |m, mut bitmap| {
            m.mask_allocation_reservations(group, &mut bitmap);
            bitmap
        })
    }

    /// Read and verify group `group`'s block bitmap against its descriptor
    /// checksum while holding the group owner, then the descriptor owner —
    /// the order every bitmap writer takes. A writer publishes the bitmap and
    /// the descriptor carrying its checksum as two metadata writes under those
    /// owners, so only a reader inside them sees a matching pair (Linux
    /// validates a block bitmap under `ext4_lock_group`). `f` runs under both
    /// owners. # Lk: group then gdt # Sleeps: y # C: O(GDT blocks + block size)
    fn with_verified_block_bitmap<R>(&self, group: u32, site: &'static [u8],
        f: impl FnOnce(&Self, Vec<u8>) -> R) -> Result<R, MountError>
    {
        let lock = self.group_lock(group);
        // SAFETY: process context with no spinlock held; group owner precedes GDT.
        let _group = unsafe { lock.lock() };
        // SAFETY: no spinlock is held while canonical metadata reads may sleep.
        let _gdt = unsafe { self.gdt_lock.lock() };
        let descriptors = self.read_gdt_bytes()?;
        let gd = gdt::parse_descriptor(&descriptors, group, &self.sb)?;
        let bitmap = if gdt::block_uninit(&descriptors, group, &self.sb) {
            init_block_bitmap_for_group(&self.sb, &descriptors, group)?
        } else {
            let bytes = self.read_metadata_block_shared(gd.block_bitmap)?.as_ref().clone();
            if !crate::csum::verify_block_bitmap_csum_at(&self.sb, &descriptors, group, &bytes) {
                crate::mount::first_csum_failure(site, group as u64, gd.block_bitmap * self.sb.block_size as u64);
                return Err(MountError::BadChecksum);
            }
            bytes
        };
        Ok(f(self, bitmap))
    }

    /// Eagerly load every allocation bitmap requested by the Linux-compatible
    /// `prefetch_block_bitmaps` option. The normal lazy path and this path
    /// read canonical metadata buffers; indexed scans derive group summaries.
    /// # C: O(groups * bitmap bytes + descriptor bytes)
    pub(crate) fn prefetch_block_bitmaps(&self) -> Result<(), MountError> {
        let indexed = self.optimize_scan();
        for group in 0..self.group_count() {
            self.with_verified_block_bitmap(group, b"block-bitmap-prefetch",
                |m, bitmap| if indexed {
                    m.update_group_summary(group, &bitmap, m.sb.clusters_in_group(group));
                })?;
        }
        Ok(())
    }

    /// Load one allocator prefetch batch from `start`, bounded by both live
    /// sysfs controls. Oxide metadata reads are synchronous, so one batch is
    /// completed before the canonical bitmap scan consumes its summaries.
    /// # C: O(min(batch, limit, groups) * block size)
    pub(crate) fn prefetch_allocator_bitmaps(&self, start: u32) -> Result<u32, MountError> {
        let groups = self.group_count();
        let count = groups.min(self.mb_prefetch()).min(self.mb_prefetch_limit());
        if count == 0 { return Ok(0); }
        for off in 0..count {
            let group = (start + off) % groups;
            self.with_verified_block_bitmap(group, b"block-bitmap-prefetch",
                |m, bitmap| m.update_group_summary(
                    group, &bitmap, m.sb.clusters_in_group(group)))?;
        }
        Ok(count)
    }

    pub(super) fn locate_block_offset(&self, phys: u64) -> Result<(u32, u32), MountError> {
        let bpg = self.sb.blocks_per_group as u64;
        if bpg == 0 || phys < self.sb.first_data_block as u64 {
            return Err(MountError::BadBlock);
        }
        let rel = phys - self.sb.first_data_block as u64;
        let group = (rel / bpg) as u32;
        let bit   = (rel % bpg) as u32;
        if group >= self.group_count() { return Err(MountError::BadBlock); }
        if bit >= self.blocks_in_group(group) { return Err(MountError::BadBlock); }
        Ok((group, bit))
    }

    /// Locate the allocation-bitmap bit containing a physical block.
    /// Descriptor counters and block bitmaps use this cluster unit. # C: O(1)
    pub(super) fn locate_allocation_cluster(&self, phys: u64) -> Result<(u32, u32), MountError> {
        let (group, block) = self.locate_block_offset(phys)?;
        let cluster = block / self.sb.cluster_ratio;
        if cluster >= self.sb.clusters_in_group(group) { return Err(MountError::BadBlock); }
        Ok((group, cluster))
    }

    pub(super) fn blocks_in_group(&self, group: u32) -> u32 {
        let total = self.blocks_count();
        let bpg   = self.sb.blocks_per_group as u64;
        let first = self.sb.first_data_block as u64 + group as u64 * bpg;
        let end   = core::cmp::min(first + bpg, total);
        end.saturating_sub(first) as u32
    }

    /// Derive allocation scan indexes from current, validated bitmap bytes.
    /// Caller holds group ownership or exclusive mount construction admission.
    /// Bytes remain owned only by the canonical metadata buffer.
    /// # C: O(block_size)
    pub(super) fn update_group_summary(&self, group: u32, bitmap: &[u8], clusters: u32) {
        let mut visible = bitmap.to_vec();
        self.mask_allocation_reservations(group, &mut visible);
        let (order, avg) = scan::free_space_orders(&visible, clusters);
        let mut s = self.state.lock();
        let old_order = s.group_free_order.insert(group, order.unwrap_or(0));
        scan::replace_order_index(&mut s.group_free_order_index, group, old_order, order);
        if order.is_none() { s.group_free_order.remove(&group); }
        let old_avg = s.group_avg_fragment_order.insert(group, avg.unwrap_or(0));
        scan::replace_order_index(&mut s.group_avg_fragment_index, group, old_avg, avg);
        if avg.is_none() { s.group_avg_fragment_order.remove(&group); }
    }

    /// Reservation-mask changes retire only affected advisory group indexes.
    /// # C: O(groups log indexed groups)
    pub(crate) fn invalidate_group_summaries(&self, groups: impl IntoIterator<Item = u32>) {
        let mut state = self.state.lock();
        for group in groups {
            let old = state.group_free_order.remove(&group);
            scan::replace_order_index(&mut state.group_free_order_index, group, old, None);
            let old = state.group_avg_fragment_order.remove(&group);
            scan::replace_order_index(&mut state.group_avg_fragment_index, group, old, None);
        }
    }

}

/// Group N's first physical block on the FS.
/// # C: O(1)
pub fn group_first_block(sb: &Superblock, group: u32) -> u64 {
    sb.first_data_block as u64 + (group as u64) * (sb.blocks_per_group as u64)
}

pub(crate) fn init_block_bitmap_for_group(sb: &Superblock, gdt_buf: &[u8], group: u32) -> Result<Vec<u8>, MountError> {
    let bs = sb.block_size as usize;
    let mut bitmap = alloc::vec![0u8; bs];
    let clusters = sb.clusters_in_group(group);
    mark_tail_used(&mut bitmap, clusters);
    mark_group_backups(sb, group, &mut bitmap);
    mark_descriptor_owned_metadata(sb, gdt_buf, group, &mut bitmap)?;
    Ok(bitmap)
}

pub(super) fn blocks_in_group_sb(sb: &Superblock, group: u32) -> u32 {
    blocks_in_group_for(sb, sb.blocks_count(), group)
}

pub(super) fn blocks_in_group_for(sb: &Superblock, total: u64, group: u32) -> u32 {
    let bpg = sb.blocks_per_group as u64;
    let first = group_first_block(sb, group);
    let end = core::cmp::min(first + bpg, total);
    end.saturating_sub(first) as u32
}

fn mark_tail_used(bitmap: &mut [u8], clusters: u32) {
    let max = bitmap.len() * 8;
    for bit in clusters as usize..max { set_bit(bitmap, bit); }
}

fn mark_group_backups(sb: &Superblock, group: u32, bitmap: &mut [u8]) {
    let gdt_blocks = div_ceil_u64(sb.group_count() as u64 * gdt::desc_size_for(sb) as u64, sb.block_size as u64);
    let has_super = sb.group_has_super(group);
    let per_block = sb.block_size / u32::from(sb.desc_size);
    let meta_group = if per_block == 0 { 0 } else { group / per_block };
    let meta = sb.feature_incompat & crate::superblock::INCOMPAT_META_BG != 0;
    let descriptors = if meta && meta_group >= sb.first_meta_bg {
        let position = group % per_block;
        u64::from(position <= 1 || position == per_block - 1)
    } else if has_super {
        if meta { u64::from(sb.first_meta_bg) } else { gdt_blocks }
    } else { 0 };
    let meta_blocks = descriptors + if has_super {
        1 + u64::from(sb.reserved_gdt_blocks)
    } else { 0 };
    if meta_blocks == 0 { return; }
    let clusters = u64::from(sb.clusters_in_group(group));
    for bit in 0..core::cmp::min(sb.blocks_to_clusters_ceil(meta_blocks), clusters) {
        set_bit(bitmap, bit as usize);
    }
}

fn mark_descriptor_owned_metadata(sb: &Superblock, gdt_buf: &[u8], group: u32, bitmap: &mut [u8]) -> Result<(), MountError> {
    let first = group_first_block(sb, group);
    let end = first + blocks_in_group_sb(sb, group) as u64;
    let table_blocks = div_ceil_u64(sb.inodes_per_group as u64 * sb.inode_size as u64, sb.block_size as u64);
    for n in 0..sb.group_count() {
        let gd = gdt::parse_descriptor(gdt_buf, n, sb)?;
        mark_phys_if_in_group(sb, bitmap, first, end, gd.block_bitmap);
        mark_phys_if_in_group(sb, bitmap, first, end, gd.inode_bitmap);
        for off in 0..table_blocks {
            mark_phys_if_in_group(sb, bitmap, first, end, gd.inode_table + off);
        }
    }
    Ok(())
}

fn mark_phys_if_in_group(sb: &Superblock, bitmap: &mut [u8], first: u64, end: u64, phys: u64) {
    if phys >= first && phys < end {
        set_bit(bitmap, ((phys - first) / u64::from(sb.cluster_ratio)) as usize);
    }
}

fn div_ceil_u64(n: u64, d: u64) -> u64 {
    if d == 0 { 0 } else { (n + d - 1) / d }
}

fn set_bit(bitmap: &mut [u8], bit: usize) {
    if bit / 8 < bitmap.len() { bitmap[bit >> 3] |= 1u8 << (bit & 7); }
}
