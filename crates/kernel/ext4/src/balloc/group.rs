use alloc::vec::Vec;
use crate::{gdt, Mount, MountError};
use super::{FreeCount, group_first_block, init_block_bitmap_for_group};
use super::runs::{find_contiguous_run, find_goal_run, find_longest_run};

impl Mount {
    /// A normalized grant reserves its unused tail in the allocator view while
    /// publishing only the requested prefix in the disk bitmap.
    /// # C: O(blocks in group + grant)
    pub(super) fn try_alloc_run_in_group_reserved(&self, group: u32, count: u32, goal_phys: Option<u64>,
        best_effort: bool, pa: Option<super::prealloc::PreallocRequest>) -> Result<Option<Vec<u64>>, MountError>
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
        self.mask_allocation_reservations(group, &mut bitmap);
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
        let offset = pa.map_or(0, |request| {
            if count >= request.offset.saturating_add(request.requested) { request.offset } else { 0 }
        });
        let used = pa.map_or(count, |request| request.requested.min(count - offset));
        if pa.is_some_and(|request| matches!(request.owner, super::prealloc::PreallocOwner::Group(_))) && offset != 0 {
            return Err(MountError::BadBlock);
        }
        let inode_ranges = match pa {
            Some(request) if matches!(request.owner, super::prealloc::PreallocOwner::Inode(_)) => Some((
                request.logical.checked_sub(offset).ok_or(MountError::BadBlock)?,
                if offset + used < count { request.logical.checked_add(used).ok_or(MountError::BadBlock)? } else { 0 },
            )),
            _ => None,
        };
        for bit in start + offset..start + offset + used { disk_bitmap[bit as usize >> 3] |= 1u8 << (bit & 7); }
        let mut gd = gd_orig;
        gd.free_blocks_count = gd.free_blocks_count.saturating_sub(used);
        gdt::write_descriptor_counters(&mut gdt_bytes, group, &self.sb, &gd)?;
        crate::csum::set_block_bitmap_csum(&self.sb, &mut gdt_bytes, group, &disk_bitmap);
        gdt::on_block_allocated(&mut gdt_bytes, group, &self.sb);
        crate::csum::stamp_group_desc_csum(&self.sb, &mut gdt_bytes, group);
        self.publish_allocation(group, &gdt_bytes, bbm_byte_off, &disk_bitmap, FreeCount::Blocks(-i64::from(used)), None)?;
        if let Some(request) = pa {
            use super::prealloc::{PreallocOwner, InodePrealloc, GroupPrealloc};
            let prefix: Vec<_> = (0..offset).map(|n| first_phys + u64::from(start + n)).collect();
            let tail: Vec<_> = (offset + used..count).map(|n| first_phys + u64::from(start + n)).collect();
            let mut state = self.state.lock();
            match request.owner {
                PreallocOwner::Inode(ino) => {
                    let pas = state.inode_prealloc.entry(ino).or_default();
                    if !prefix.is_empty() { pas.push(InodePrealloc::new(inode_ranges.unwrap().0, prefix)); }
                    if !tail.is_empty() { pas.push(InodePrealloc::new(inode_ranges.unwrap().1, tail)); }
                }
                PreallocOwner::Group(cpu) => {
                    if !tail.is_empty() {
                        let order = super::prealloc::group_prealloc_order(request.requested);
                        let entries = state.group_prealloc.entry((cpu, group, order)).or_default();
                        entries.push(GroupPrealloc { blocks: tail, reserved: 0 });
                        super::prealloc::trim_group_preallocations(entries);
                    }
                }
            }
        }
        self.flush_pending_tx()?;
        self.publish_group_bitmap(group, bbm_byte_off, disk_bitmap);
        Ok(Some((0..count).map(|n| first_phys + u64::from(start + n)).collect()))
    }
}
