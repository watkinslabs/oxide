use alloc::vec::Vec;
use crate::{gdt, Mount, MountError, Superblock};
use super::scan;

impl Mount {
    /// Eagerly load every allocation bitmap requested by the Linux-compatible
    /// `prefetch_block_bitmaps` option. The normal lazy path and this path
    /// publish through the same bitmap cache and summaries.
    pub(crate) fn prefetch_block_bitmaps(&self) -> Result<(), MountError> {
        for group in 0..self.sb.group_count() {
            let gdt_bytes = self.read_gdt_bytes()?;
            let gd = gdt::parse_descriptor(&gdt_bytes, group, &self.sb)?;
            let byte_off = gd.block_bitmap * self.sb.block_size as u64;
            if self.state.lock().block_bitmap_cache.contains_key(&byte_off) { continue; }
            let uninit = gdt::block_uninit(&gdt_bytes, group, &self.sb);
            let bitmap = if uninit {
                init_block_bitmap_for_group(&self.sb, &gdt_bytes, group)?
            } else {
                let bitmap = self.read_meta_byte_range(byte_off, self.sb.block_size as usize)?;
                if !crate::csum::verify_block_bitmap_csum_at(
                    &self.sb, &gdt_bytes, group, &bitmap) {
                    crate::mount::first_csum_failure(b"block-bitmap-prefetch", group as u64, byte_off);
                    return Err(MountError::BadChecksum);
                }
                bitmap
            };
            self.publish_group_bitmap(group, byte_off, bitmap);
        }
        Ok(())
    }

    pub(super) fn locate_block(&self, phys: u64) -> Result<(u32, u32), MountError> {
        let bpg = self.sb.blocks_per_group as u64;
        if bpg == 0 || phys < self.sb.first_data_block as u64 {
            return Err(MountError::BadBlock);
        }
        let rel = phys - self.sb.first_data_block as u64;
        let group = (rel / bpg) as u32;
        let bit   = (rel % bpg) as u32;
        if group >= self.sb.group_count() { return Err(MountError::BadBlock); }
        if bit >= self.blocks_in_group(group) { return Err(MountError::BadBlock); }
        Ok((group, bit))
    }

    pub(super) fn blocks_in_group(&self, group: u32) -> u32 {
        let total = self.sb.blocks_count();
        let bpg   = self.sb.blocks_per_group as u64;
        let first = self.sb.first_data_block as u64 + group as u64 * bpg;
        let end   = core::cmp::min(first + bpg, total);
        end.saturating_sub(first) as u32
    }

    /// Publish the validated bitmap and its free-space summaries only
    /// after the metadata transaction is durable. The summary is advisory;
    /// the bitmap remains the allocation authority.
    /// # C: O(block_size)
    pub(super) fn publish_group_bitmap(&self, group: u32, byte_off: u64, bitmap: Vec<u8>) {
        // A running JBD2 transaction owns the running_buffers image. A per-operation
        // bitmap result may be older than another handle's staged bytes, so
        // never publish it into the clean/advisory cache before commit.
        if self.state.lock().running_buffers.is_some() { return; }
        let mut visible = bitmap.clone();
        self.mask_allocation_reservations(group, &mut visible);
        let order = scan::largest_free_order(&visible, self.blocks_in_group(group));
        let avg = scan::average_fragment_order(&visible, self.blocks_in_group(group));
        let mut s = self.state.lock();
        s.block_bitmap_cache.insert(byte_off, bitmap);
        let old_order = s.group_free_order.insert(group, order.unwrap_or(0));
        scan::replace_order_index(&mut s.group_free_order_index, group, old_order, order);
        if order.is_none() { s.group_free_order.remove(&group); }
        let old_avg = s.group_avg_fragment_order.insert(group, avg.unwrap_or(0));
        scan::replace_order_index(&mut s.group_avg_fragment_index, group, old_avg, avg);
        if avg.is_none() { s.group_avg_fragment_order.remove(&group); }
    }

    pub(super) fn cached_group_bitmap(&self, byte_off: u64) -> Option<Vec<u8>> {
        let s = self.state.lock();
        // Dirty running_buffers bytes are the sole transaction image; a clean cached
        // bitmap is not eligible while that LBA is staged.
        if s.running_buffers.as_ref().is_some_and(|running_buffers| running_buffers.contains(&byte_off)) { return None; }
        s.block_bitmap_cache.get(&byte_off).cloned()
    }
}

/// Group N's first physical block on the FS.
/// # C: O(1)
pub fn group_first_block(sb: &Superblock, group: u32) -> u64 {
    sb.first_data_block as u64 + (group as u64) * (sb.blocks_per_group as u64)
}

pub(super) fn init_block_bitmap_for_group(sb: &Superblock, gdt_buf: &[u8], group: u32) -> Result<Vec<u8>, MountError> {
    let bs = sb.block_size as usize;
    let mut bitmap = alloc::vec![0u8; bs];
    let blocks = blocks_in_group_sb(sb, group);
    mark_tail_used(&mut bitmap, blocks);
    mark_group_backups(sb, group, &mut bitmap);
    mark_descriptor_owned_metadata(sb, gdt_buf, group, &mut bitmap)?;
    Ok(bitmap)
}

pub(super) fn blocks_in_group_sb(sb: &Superblock, group: u32) -> u32 {
    let bpg = sb.blocks_per_group as u64;
    let first = group_first_block(sb, group);
    let end = core::cmp::min(first + bpg, sb.blocks_count());
    end.saturating_sub(first) as u32
}

fn mark_tail_used(bitmap: &mut [u8], blocks: u32) {
    let max = bitmap.len() * 8;
    for bit in blocks as usize..max { set_bit(bitmap, bit); }
}

fn mark_group_backups(sb: &Superblock, group: u32, bitmap: &mut [u8]) {
    if !sb.group_has_super(group) { return; }
    let gdt_blocks = div_ceil_u64(sb.group_count() as u64 * gdt::desc_size_for(sb) as u64, sb.block_size as u64);
    let meta = 1 + gdt_blocks + sb.reserved_gdt_blocks as u64;
    let blocks = blocks_in_group_sb(sb, group) as u64;
    for bit in 0..core::cmp::min(meta, blocks) { set_bit(bitmap, bit as usize); }
}

fn mark_descriptor_owned_metadata(sb: &Superblock, gdt_buf: &[u8], group: u32, bitmap: &mut [u8]) -> Result<(), MountError> {
    let first = group_first_block(sb, group);
    let end = first + blocks_in_group_sb(sb, group) as u64;
    let table_blocks = div_ceil_u64(sb.inodes_per_group as u64 * sb.inode_size as u64, sb.block_size as u64);
    for n in 0..sb.group_count() {
        let gd = gdt::parse_descriptor(gdt_buf, n, sb)?;
        mark_phys_if_in_group(bitmap, first, end, gd.block_bitmap);
        mark_phys_if_in_group(bitmap, first, end, gd.inode_bitmap);
        for off in 0..table_blocks { mark_phys_if_in_group(bitmap, first, end, gd.inode_table + off); }
    }
    Ok(())
}

fn mark_phys_if_in_group(bitmap: &mut [u8], first: u64, end: u64, phys: u64) {
    if phys >= first && phys < end { set_bit(bitmap, (phys - first) as usize); }
}

fn div_ceil_u64(n: u64, d: u64) -> u64 {
    if d == 0 { 0 } else { (n + d - 1) / d }
}

fn set_bit(bitmap: &mut [u8], bit: usize) {
    if bit / 8 < bitmap.len() { bitmap[bit >> 3] |= 1u8 << (bit & 7); }
}
