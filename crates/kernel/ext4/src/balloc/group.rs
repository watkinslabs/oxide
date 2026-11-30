use alloc::vec::Vec;
use crate::{gdt, Mount, MountError};
use super::{FreeCount, group_first_block, init_block_bitmap_for_group};
use super::runs::{find_contiguous_run, find_first_clear, find_goal_run, find_longest_run};

impl Mount {
    /// Try to find a free bit in `group`. Returns Ok(Some(phys))
    /// on success, Ok(None) if the group is full per its descriptor.
    /// # C: O(block_size)
    pub(super) fn try_alloc_in_group(&self, group: u32) -> Result<Option<u64>, MountError> {
        let group_lock = self.group_lock(group);
        // SAFETY: process context, with no spinlock held.
        let _group_guard = unsafe { group_lock.lock() };
        // SAFETY: the GDT owner is a sleepable leaf and no spinlock is held.
        let _gdt_guard = unsafe { self.gdt_lock.lock() };
        let mut gdt_bytes = self.read_gdt_bytes()?;
        let gd_orig = gdt::parse_descriptor(&gdt_bytes, group, &self.sb)?;
        if gd_orig.free_blocks_count == 0 { return Ok(None); }
        let bbm_byte_off = gd_orig.block_bitmap * (self.sb.block_size as u64);
        let uninit = gdt::block_uninit(&gdt_bytes, group, &self.sb);
        let cached = self.cached_group_bitmap(bbm_byte_off);
        let mut bitmap = if let Some(bitmap) = cached {
            bitmap
        } else if uninit {
            init_block_bitmap_for_group(&self.sb, &gdt_bytes, group)?
        } else {
            let bitmap = self.read_meta_byte_range(bbm_byte_off, self.sb.block_size as usize)?;
            if !crate::csum::verify_block_bitmap_csum_at(&self.sb, &gdt_bytes, group, &bitmap) {
                crate::mount::first_csum_failure(b"block-bitmap-alloc", group as u64, bbm_byte_off);
                return Err(MountError::BadChecksum);
            }
            bitmap
        };
        let mut disk_bitmap = bitmap.clone();
        // The bitmap contains durable claims, including a data PA currently
        // being inserted. Only the scan copy needs the reservation mask.
        self.mask_group_prealloc(group, &mut bitmap);
        let blocks_in_group = self.blocks_in_group(group);
        let bit = match find_first_clear(&bitmap, blocks_in_group) {
            Some(b) => b,
            None    => return Ok(None),
        };
        bitmap[bit >> 3] |= 1u8 << (bit & 7);
        disk_bitmap[bit >> 3] |= 1u8 << (bit & 7);
        let mut gd = gd_orig;
        gd.free_blocks_count = gd.free_blocks_count.saturating_sub(1);
        gdt::write_descriptor_counters(&mut gdt_bytes, group, &self.sb, &gd)?;
        crate::csum::set_block_bitmap_csum(&self.sb, &mut gdt_bytes, group, &disk_bitmap);
        gdt::on_block_allocated(&mut gdt_bytes, group, &self.sb);
        crate::csum::stamp_group_desc_csum(&self.sb, &mut gdt_bytes, group);
        self.publish_allocation(group, &gdt_bytes, bbm_byte_off, &disk_bitmap, FreeCount::Blocks(-1), None)?;
        // Force commit so the next alloc_block within the same
        // outer scope reads the updated bitmap from disk.
        self.flush_pending_tx()?;
        // Cache the authoritative on-disk image; the preallocation-masked
        // `bitmap` is only the allocator's visible scan view.
        self.publish_group_bitmap(group, bbm_byte_off, disk_bitmap);
        let phys = group_first_block(&self.sb, group) + bit as u64;
        Ok(Some(phys))
    }

    /// Reserve one contiguous run in a group and persist its bitmap/counters.
    /// The stripe-aligned candidate is tried first for requests at least as
    /// wide as the configured stripe; an exact goal still follows Linux's
    /// stricter equal-length stripe rule.
    pub(super) fn try_alloc_run_in_group(&self, group: u32, count: u32, goal_phys: Option<u64>)
        -> Result<Option<Vec<u64>>, MountError>
    {
        self.try_alloc_run_in_group_sized(group, count, goal_phys, false)
    }

    /// `best_effort` takes the longest run this group can offer when none
    /// reaches `count`, the way the reference uses the biggest extent it found
    /// rather than reporting the volume full. The caller maps what it gets and
    /// comes back for the rest.
    /// # C: O(blocks in group) scan + one bitmap/GDT/SB write
    pub(super) fn try_alloc_run_in_group_sized(&self, group: u32, count: u32, goal_phys: Option<u64>,
        best_effort: bool) -> Result<Option<Vec<u64>>, MountError>
    {
        let group_lock = self.group_lock(group);
        // SAFETY: process context, with no spinlock held.
        let _group_guard = unsafe { group_lock.lock() };
        // SAFETY: the GDT owner is a sleepable leaf and no spinlock is held.
        let _gdt_guard = unsafe { self.gdt_lock.lock() };
        let mut gdt_bytes = self.read_gdt_bytes()?;
        let gd_orig = gdt::parse_descriptor(&gdt_bytes, group, &self.sb)?;
        let floor = if best_effort { 1 } else { count };
        if u32::from(gd_orig.free_blocks_count) < floor { return Ok(None); }
        let bbm_byte_off = gd_orig.block_bitmap * (self.sb.block_size as u64);
        let uninit = gdt::block_uninit(&gdt_bytes, group, &self.sb);
        let cached = self.cached_group_bitmap(bbm_byte_off);
        let mut bitmap = if let Some(bitmap) = cached {
            bitmap
        } else if uninit {
            init_block_bitmap_for_group(&self.sb, &gdt_bytes, group)?
        } else {
            let bitmap = self.read_meta_byte_range(bbm_byte_off, self.sb.block_size as usize)?;
            if !crate::csum::verify_block_bitmap_csum_at(&self.sb, &gdt_bytes, group, &bitmap) {
                crate::mount::first_csum_failure(b"block-bitmap-alloc-run", group as u64, bbm_byte_off);
                return Err(MountError::BadChecksum);
            }
            bitmap
        };
        let mut disk_bitmap = bitmap.clone();
        // The bitmap contains durable claims, including a data PA currently
        // being inserted. Only the scan copy needs the reservation mask.
        self.mask_group_prealloc(group, &mut bitmap);
        let blocks = self.blocks_in_group(group);
        let stripe = self.behaviour().stripe;
        let first_phys = group_first_block(&self.sb, group);
        let goal_bit = goal_phys.and_then(|phys| {
            let bit = phys.checked_sub(first_phys)?;
            (bit < u64::from(blocks)).then_some(bit as u32)
        });
        let goal = goal_bit.and_then(|bit| find_goal_run(
            &bitmap, blocks, count, first_phys, bit, stripe));
        let aligned = if goal.is_none() && count >= stripe && stripe > 1 {
            find_contiguous_run(&bitmap, blocks, count, first_phys, Some(stripe))
        } else { None };
        let start = goal.or(aligned).or_else(|| find_contiguous_run(&bitmap, blocks, count, first_phys, None));
        let (start, count) = match start {
            Some(start) => (start, count),
            None if best_effort => match find_longest_run(&bitmap, blocks, count) {
                Some(found) => found,
                None => return Ok(None),
            },
            None => return Ok(None),
        };
        for bit in start..start + count {
            bitmap[bit as usize >> 3] |= 1u8 << (bit & 7);
            disk_bitmap[bit as usize >> 3] |= 1u8 << (bit & 7);
        }
        let mut gd = gd_orig;
        gd.free_blocks_count = gd.free_blocks_count.saturating_sub(count);
        gdt::write_descriptor_counters(&mut gdt_bytes, group, &self.sb, &gd)?;
        crate::csum::set_block_bitmap_csum(&self.sb, &mut gdt_bytes, group, &disk_bitmap);
        gdt::on_block_allocated(&mut gdt_bytes, group, &self.sb);
        crate::csum::stamp_group_desc_csum(&self.sb, &mut gdt_bytes, group);
        self.publish_allocation(group, &gdt_bytes, bbm_byte_off, &disk_bitmap, FreeCount::Blocks(-i64::from(count)), None)?;
        self.flush_pending_tx()?;
        // Cache the authoritative on-disk image; the preallocation-masked
        // `bitmap` is only the allocator's visible scan view.
        self.publish_group_bitmap(group, bbm_byte_off, disk_bitmap);
        Ok(Some((0..count).map(|n| first_phys + u64::from(start + n)).collect()))
    }
}
