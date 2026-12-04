use crate::{gdt, MountError};
use crate::mount::Mount;
use crate::superblock::{SB_OFF_BLOCKS_HI, SB_OFF_BLOCKS_LO, SB_OFF_FREE_BLOCKS_HI,
    SB_OFF_FREE_BLOCKS_LO, SB_OFF_FREE_INODES, SB_OFF_INODES_COUNT, SB_OFF_R_BLOCKS_HI,
    SB_OFF_R_BLOCKS_LO, SUPERBLOCK_LEN};

#[path = "resize/automatic.rs"]
mod automatic;

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
struct NewGroupPlan {
    group: u32,
    start: u64,
    end: u64,
    block_bitmap: u64,
    inode_bitmap: u64,
    inode_table: u64,
    inode_table_blocks: u32,
    blocks_count: u32,
    free_blocks_count: u32,
    reserved_blocks: u16,
    gdt_len: usize,
}

impl Mount {
    /// Add exactly the next block group from a validated native resize record.
    /// # C: O(group metadata blocks + descriptor table)
    pub fn group_add(&self, input: vfs::Ext4NewGroupInput) -> Result<(), MountError> {
        if self.dev.is_read_only() { return Err(MountError::ReadOnly); }
        // SAFETY: resize ioctl execution is sleepable process context.
        let _control = unsafe { self.ioctl_control.lock() };
        self.group_add_locked(input)
    }

    fn group_add_locked(&self, input: vfs::Ext4NewGroupInput) -> Result<(), MountError> {
        let plan = self.plan_new_group(input)?;
        self.run_journaled(crate::JournalCredits::new(plan.inode_table_blocks as usize + 4, 0),
            |mount| mount.publish_new_group(plan))
    }

    fn publish_new_group(&self, plan: NewGroupPlan) -> Result<(), MountError> {
        let group_lock = self.group_lock(plan.group);
        // SAFETY: allocation-group ownership precedes the descriptor owner.
        let _group = unsafe { group_lock.lock() };
        // SAFETY: no spinlock is held; GDT ownership follows the group owner.
        let _gdt = unsafe { self.gdt_lock.lock() };
        let mut descriptors = self.read_gdt_bytes()?;
        descriptors.resize(plan.gdt_len, 0);
        let descriptor = gdt::GroupDesc { block_bitmap: plan.block_bitmap,
            inode_bitmap: plan.inode_bitmap, inode_table: plan.inode_table,
            free_clusters_count: plan.free_blocks_count,
            free_inodes_count: self.sb.inodes_per_group, used_dirs_count: 0 };
        gdt::write_new_descriptor(&mut descriptors, plan.group, &self.sb, &descriptor,
            gdt::EXT4_BG_INODE_ZEROED, self.sb.inodes_per_group)?;

        let mut target_format = self.sb;
        target_format.blocks_count_lo = plan.end as u32;
        target_format.blocks_count_hi = (plan.end >> 32) as u32;
        target_format.inodes_count = target_format.inodes_count
            .checked_add(self.sb.inodes_per_group).ok_or(MountError::BadBlock)?;
        let block_bitmap = crate::balloc::init_block_bitmap_for_group(
            &target_format, &descriptors, plan.group)?;
        let mut inode_bitmap = alloc::vec![0u8; self.sb.block_size as usize];
        for bit in self.sb.inodes_per_group as usize..inode_bitmap.len() * 8 {
            inode_bitmap[bit >> 3] |= 1u8 << (bit & 7);
        }
        crate::csum::set_block_bitmap_csum(&self.sb, &mut descriptors, plan.group, &block_bitmap);
        crate::csum::set_inode_bitmap_csum(&self.sb, &mut descriptors, plan.group, &inode_bitmap);
        crate::csum::stamp_group_desc_csum(&self.sb, &mut descriptors, plan.group);

        let bs = self.sb.block_size as usize;
        let desc_per_block = bs / usize::from(self.sb.desc_size);
        let desc_block = plan.group as usize / desc_per_block;
        let desc_in_block = plan.group as usize % desc_per_block;
        let descriptor_offset = self.gdt_block_byte_offset(desc_block as u32);
        let mut descriptor_block = self.read_meta_byte_range(descriptor_offset, bs)?;
        let desc_off = desc_in_block * usize::from(self.sb.desc_size);
        let table_off = plan.group as usize * usize::from(self.sb.desc_size);
        descriptor_block[desc_off..desc_off + usize::from(self.sb.desc_size)]
            .copy_from_slice(&descriptors[table_off..table_off + usize::from(self.sb.desc_size)]);

        let block_bitmap_offset = plan.block_bitmap * u64::from(self.sb.block_size);
        let inode_bitmap_offset = plan.inode_bitmap * u64::from(self.sb.block_size);
        let table_offset = plan.inode_table * u64::from(self.sb.block_size);
        let zero_table_block = alloc::vec![0u8; bs];
        let mut ranges = alloc::vec![(block_bitmap_offset, bs), (inode_bitmap_offset, bs)];
        let mut seeds: alloc::vec::Vec<(u64, &[u8])> = alloc::vec![
            (block_bitmap_offset, block_bitmap.as_slice()),
            (inode_bitmap_offset, inode_bitmap.as_slice())];
        for block in 0..plan.inode_table_blocks {
            let offset = table_offset + u64::from(block) * u64::from(self.sb.block_size);
            ranges.push((offset, bs));
            seeds.push((offset, zero_table_block.as_slice()));
        }
        let descriptor_index = ranges.len();
        ranges.push((descriptor_offset, bs));
        seeds.push((descriptor_offset, descriptor_block.as_slice()));
        let superblock_index = ranges.len();
        ranges.push((self.superblock_offset(), SUPERBLOCK_LEN));
        self.metadata_modify_ranges_seeded_resize(&ranges, &seeds, plan.end, plan.gdt_len,
            |index, slot| {
                if index == superblock_index {
                    update_new_group_superblock(slot, &plan, &self.sb)
                } else if index <= descriptor_index { Ok(()) }
                else { Err(MountError::BadBlock) }
            })?;
        self.invalidate_group_summaries([plan.group]);
        Ok(())
    }

    fn plan_new_group(&self, input: vfs::Ext4NewGroupInput)
        -> Result<NewGroupPlan, MountError>
    {
        if self.sb.has_bigalloc() || self.sb.has_sparse_super2() {
            return Err(MountError::UnsupportedFeature);
        }
        if self.superblock_offset() != crate::superblock::SUPERBLOCK_OFFSET {
            return Err(MountError::UnsupportedFeature);
        }
        let start = self.blocks_count();
        let group = self.group_count();
        if input.group != group || self.sb.blocks_per_group == 0
            || start.checked_sub(u64::from(self.sb.first_data_block))
                .is_none_or(|blocks| blocks % u64::from(self.sb.blocks_per_group) != 0)
            || input.blocks_count == 0 || input.blocks_count > self.sb.blocks_per_group
            || input.reserved_blocks > (input.blocks_count / 5) as u16
        {
            return Err(MountError::BadBlock);
        }
        let end = start.checked_add(u64::from(input.blocks_count)).ok_or(MountError::BadBlock)?;
        let target_bytes = end.checked_mul(u64::from(self.sb.block_size))
            .ok_or(MountError::BadBlock)?;
        let device_bytes = self.dev.capacity_blocks().checked_mul(u64::from(self.dev.block_size()))
            .ok_or(MountError::BadBlock)?;
        if target_bytes > device_bytes { return Err(MountError::BadBlock); }

        let dsize = usize::from(gdt::desc_size_for(&self.sb));
        let old_gdt_len = self.state.lock().gdt_len;
        let gdt_len = (group as usize + 1).checked_mul(dsize).ok_or(MountError::BadBlock)?;
        let bs = self.sb.block_size as usize;
        let old_gdt_blocks = old_gdt_len.div_ceil(bs);
        let new_gdt_blocks = gdt_len.div_ceil(bs);
        if new_gdt_blocks > old_gdt_blocks
            && (!self.sb.has_sparse_super() || !self.sb.has_resize_inode()
                || self.sb.reserved_gdt_blocks == 0)
        {
            return Err(MountError::UnsupportedFeature);
        }
        let overhead = self.new_group_overhead(group, old_gdt_blocks as u32)
            .ok_or(MountError::BadBlock)?;
        let inode_table_blocks = u64::from(self.sb.inodes_per_group)
            .checked_mul(u64::from(self.sb.inode_size)).ok_or(MountError::BadBlock)?
            .div_ceil(u64::from(self.sb.block_size));
        let metadata_blocks = u64::from(overhead).checked_add(2)
            .and_then(|n| n.checked_add(inode_table_blocks)).ok_or(MountError::BadBlock)?;
        let free_blocks_count = u64::from(input.blocks_count).checked_sub(metadata_blocks)
            .and_then(|n| u32::try_from(n).ok()).ok_or(MountError::BadBlock)?;
        let meta_end = start.checked_add(u64::from(overhead)).ok_or(MountError::BadBlock)?;
        let inode_table_end = input.inode_table.checked_add(inode_table_blocks)
            .ok_or(MountError::BadBlock)?;
        let in_group = |block: u64| block >= start && block < end;
        let in_overhead = |block: u64| block >= start && block < meta_end;
        if !in_group(input.block_bitmap) || !in_group(input.inode_bitmap)
            || !in_group(input.inode_table) || inode_table_end <= input.inode_table
            || inode_table_end > end || input.block_bitmap == input.inode_bitmap
            || (input.block_bitmap >= input.inode_table && input.block_bitmap < inode_table_end)
            || (input.inode_bitmap >= input.inode_table && input.inode_bitmap < inode_table_end)
            || in_overhead(input.block_bitmap) || in_overhead(input.inode_bitmap)
            || in_overhead(input.inode_table) || in_overhead(inode_table_end - 1)
        {
            return Err(MountError::BadBlock);
        }
        Ok(NewGroupPlan { group, start, end, block_bitmap: input.block_bitmap,
            inode_bitmap: input.inode_bitmap, inode_table: input.inode_table,
            inode_table_blocks: inode_table_blocks as u32, blocks_count: input.blocks_count,
            free_blocks_count, reserved_blocks: input.reserved_blocks, gdt_len })
    }

    fn new_group_overhead(&self, group: u32, gdt_blocks: u32) -> Option<u32> {
        let per_block = self.sb.block_size / u32::from(self.sb.desc_size);
        if per_block == 0 { return None; }
        let meta_group = group / per_block;
        let has_super = self.sb.group_has_super(group);
        let descriptor_blocks = if self.sb.feature_incompat & crate::superblock::INCOMPAT_META_BG == 0
            || meta_group < self.sb.first_meta_bg
        {
            if !has_super { 0 } else if self.sb.feature_incompat & crate::superblock::INCOMPAT_META_BG != 0 {
                self.sb.first_meta_bg
            } else { gdt_blocks }
        } else {
            let position = group % per_block;
            u32::from(position <= 1 || position == per_block - 1)
        };
        descriptor_blocks.checked_add(if has_super {
            1 + u32::from(self.sb.reserved_gdt_blocks)
        } else { 0 })
    }

    /// Extend the existing final block group without creating a new group.
    /// The bitmap, descriptor, and selected superblock publish as one journal
    /// transaction; canonical metadata buffers remain the sole live owner.
    /// # C: O(block size + GDT blocks)
    pub fn group_extend(&self, target_blocks: u64) -> Result<(), MountError> {
        if self.dev.is_read_only() { return Err(MountError::ReadOnly); }
        if self.sb.has_bigalloc() { return Err(MountError::UnsupportedFeature); }
        // SAFETY: resize ioctl execution is sleepable process context.
        let _control = unsafe { self.ioctl_control.lock() };
        self.group_extend_locked(target_blocks)
    }

    fn group_extend_locked(&self, target_blocks: u64) -> Result<(), MountError> {
        let old_blocks = self.blocks_count();
        if target_blocks == 0 || target_blocks == old_blocks { return Ok(()); }
        if target_blocks < old_blocks { return Err(MountError::BadBlock); }
        let groups = self.group_count();
        let group = groups.checked_sub(1).ok_or(MountError::BadBlock)?;
        let first = u64::from(self.sb.first_data_block)
            .checked_add(u64::from(group) * u64::from(self.sb.blocks_per_group))
            .ok_or(MountError::BadBlock)?;
        let end = first.checked_add(u64::from(self.sb.blocks_per_group))
            .ok_or(MountError::BadBlock)?;
        if old_blocks < first || target_blocks > end { return Err(MountError::BadBlock); }
        let device_bytes = self.dev.capacity_blocks()
            .checked_mul(u64::from(self.dev.block_size())).ok_or(MountError::BadBlock)?;
        let target_bytes = target_blocks.checked_mul(u64::from(self.sb.block_size))
            .ok_or(MountError::BadBlock)?;
        if target_bytes > device_bytes { return Err(MountError::BadBlock); }

        self.run_journaled(crate::JournalCredits::new(3, 0), |mount| {
            mount.publish_group_extension(group, first, old_blocks, target_blocks)
        })
    }

    fn publish_group_extension(&self, group: u32, first: u64, old_blocks: u64,
        target_blocks: u64) -> Result<(), MountError>
    {
        let group_lock = self.group_lock(group);
        // SAFETY: allocation-group ownership precedes the descriptor owner.
        let _group = unsafe { group_lock.lock() };
        // SAFETY: no spinlock is held; GDT ownership follows the group owner.
        let _gdt = unsafe { self.gdt_lock.lock() };
        let mut descriptors = self.read_gdt_bytes()?;
        let mut descriptor = gdt::parse_descriptor(&descriptors, group, &self.sb)?;
        let bitmap_offset = descriptor.block_bitmap * u64::from(self.sb.block_size);
        let mut bitmap = if gdt::block_uninit(&descriptors, group, &self.sb) {
            crate::balloc::init_block_bitmap_for_group(&self.sb, &descriptors, group)?
        } else {
            let bytes = self.read_meta_byte_range(bitmap_offset, self.sb.block_size as usize)?;
            if !crate::csum::verify_block_bitmap_csum_at(
                &self.sb, &descriptors, group, &bytes) { return Err(MountError::BadChecksum); }
            bytes
        };
        let first_bit = u32::try_from(old_blocks.checked_sub(first).ok_or(MountError::BadBlock)?)
            .map_err(|_| MountError::BadBlock)?;
        let added = u32::try_from(target_blocks.checked_sub(old_blocks).ok_or(MountError::BadBlock)?)
            .map_err(|_| MountError::BadBlock)?;
        for bit in first_bit..first_bit.checked_add(added).ok_or(MountError::BadBlock)? {
            let byte = bitmap.get_mut(bit as usize >> 3).ok_or(MountError::BadBlock)?;
            let mask = 1u8 << (bit & 7);
            if *byte & mask == 0 { return Err(MountError::BadBlock); }
            *byte &= !mask;
        }
        descriptor.free_clusters_count = descriptor.free_clusters_count.checked_add(added)
            .ok_or(MountError::BadBlock)?;
        gdt::write_descriptor_counters(&mut descriptors, group, &self.sb, &descriptor)?;
        crate::csum::set_block_bitmap_csum(&self.sb, &mut descriptors, group, &bitmap);
        crate::csum::stamp_group_desc_csum(&self.sb, &mut descriptors, group);

        let bs = self.sb.block_size as usize;
        let descriptor_block = group as usize * gdt::desc_size_for(&self.sb) as usize / bs;
        let descriptor_offset = self.gdt_block_byte_offset(descriptor_block as u32);
        let descriptor_bytes = &descriptors[descriptor_block * bs..
            ((descriptor_block + 1) * bs).min(descriptors.len())];
        let ranges = [(bitmap_offset, bitmap.len()), (descriptor_offset, descriptor_bytes.len()),
            (self.superblock_offset(), SUPERBLOCK_LEN)];
        let seeds = [(bitmap_offset, bitmap.as_slice()), (descriptor_offset, descriptor_bytes)];
        self.metadata_modify_ranges_seeded(&ranges, &seeds, |index, slot| match index {
            0 => { if bitmap.len() != bs { slot.copy_from_slice(&bitmap); } Ok(()) }
            1 => { if descriptor_bytes.len() != bs { slot.copy_from_slice(descriptor_bytes); } Ok(()) }
            2 => update_superblock_geometry(slot, target_blocks, u64::from(added), &self.sb),
            _ => Err(MountError::BadBlock),
        })?;
        self.invalidate_group_summaries([group]);
        Ok(())
    }
}

fn update_superblock_geometry(bytes: &mut [u8], blocks: u64, added_free: u64,
    format: &crate::Superblock) -> Result<(), MountError>
{
    let free_lo = u32::from_le_bytes(bytes[SB_OFF_FREE_BLOCKS_LO..SB_OFF_FREE_BLOCKS_LO + 4]
        .try_into().unwrap());
    let free_hi = u32::from_le_bytes(bytes[SB_OFF_FREE_BLOCKS_HI..SB_OFF_FREE_BLOCKS_HI + 4]
        .try_into().unwrap());
    let free = (u64::from(free_lo) | u64::from(free_hi) << 32)
        .checked_add(added_free).ok_or(MountError::BadBlock)?;
    if free > blocks { return Err(MountError::BadBlock); }
    bytes[SB_OFF_BLOCKS_LO..SB_OFF_BLOCKS_LO + 4].copy_from_slice(&(blocks as u32).to_le_bytes());
    bytes[SB_OFF_BLOCKS_HI..SB_OFF_BLOCKS_HI + 4]
        .copy_from_slice(&((blocks >> 32) as u32).to_le_bytes());
    bytes[SB_OFF_FREE_BLOCKS_LO..SB_OFF_FREE_BLOCKS_LO + 4]
        .copy_from_slice(&(free as u32).to_le_bytes());
    bytes[SB_OFF_FREE_BLOCKS_HI..SB_OFF_FREE_BLOCKS_HI + 4]
        .copy_from_slice(&((free >> 32) as u32).to_le_bytes());
    crate::csum::stamp_superblock_csum(format, bytes);
    Ok(())
}

fn update_new_group_superblock(bytes: &mut [u8], plan: &NewGroupPlan,
    format: &crate::Superblock) -> Result<(), MountError>
{
    let old_blocks = u64::from(u32::from_le_bytes(bytes[SB_OFF_BLOCKS_LO..SB_OFF_BLOCKS_LO + 4]
        .try_into().unwrap())) | u64::from(u32::from_le_bytes(
        bytes[SB_OFF_BLOCKS_HI..SB_OFF_BLOCKS_HI + 4].try_into().unwrap())) << 32;
    if old_blocks != plan.start { return Err(MountError::BadBlock); }
    let old_free = u64::from(u32::from_le_bytes(bytes[SB_OFF_FREE_BLOCKS_LO..SB_OFF_FREE_BLOCKS_LO + 4]
        .try_into().unwrap())) | u64::from(u32::from_le_bytes(
        bytes[SB_OFF_FREE_BLOCKS_HI..SB_OFF_FREE_BLOCKS_HI + 4].try_into().unwrap())) << 32;
    let free = old_free.checked_add(u64::from(plan.free_blocks_count)).ok_or(MountError::BadBlock)?;
    let inodes = u32::from_le_bytes(bytes[SB_OFF_INODES_COUNT..SB_OFF_INODES_COUNT + 4]
        .try_into().unwrap()).checked_add(format.inodes_per_group).ok_or(MountError::BadBlock)?;
    let free_inodes = u32::from_le_bytes(bytes[SB_OFF_FREE_INODES..SB_OFF_FREE_INODES + 4]
        .try_into().unwrap()).checked_add(format.inodes_per_group).ok_or(MountError::BadBlock)?;
    let old_reserved = u64::from(u32::from_le_bytes(bytes[SB_OFF_R_BLOCKS_LO..SB_OFF_R_BLOCKS_LO + 4]
        .try_into().unwrap())) | u64::from(u32::from_le_bytes(
        bytes[SB_OFF_R_BLOCKS_HI..SB_OFF_R_BLOCKS_HI + 4].try_into().unwrap())) << 32;
    let reserved = old_reserved.checked_mul(100).ok_or(MountError::BadBlock)? / old_blocks
        * u64::from(plan.blocks_count) / 100;
    let reserved = old_reserved.checked_add(reserved).ok_or(MountError::BadBlock)?;
    bytes[SB_OFF_BLOCKS_LO..SB_OFF_BLOCKS_LO + 4]
        .copy_from_slice(&(plan.end as u32).to_le_bytes());
    bytes[SB_OFF_BLOCKS_HI..SB_OFF_BLOCKS_HI + 4]
        .copy_from_slice(&((plan.end >> 32) as u32).to_le_bytes());
    bytes[SB_OFF_FREE_BLOCKS_LO..SB_OFF_FREE_BLOCKS_LO + 4]
        .copy_from_slice(&(free as u32).to_le_bytes());
    bytes[SB_OFF_FREE_BLOCKS_HI..SB_OFF_FREE_BLOCKS_HI + 4]
        .copy_from_slice(&((free >> 32) as u32).to_le_bytes());
    bytes[SB_OFF_INODES_COUNT..SB_OFF_INODES_COUNT + 4].copy_from_slice(&inodes.to_le_bytes());
    bytes[SB_OFF_FREE_INODES..SB_OFF_FREE_INODES + 4].copy_from_slice(&free_inodes.to_le_bytes());
    bytes[SB_OFF_R_BLOCKS_LO..SB_OFF_R_BLOCKS_LO + 4]
        .copy_from_slice(&(reserved as u32).to_le_bytes());
    bytes[SB_OFF_R_BLOCKS_HI..SB_OFF_R_BLOCKS_HI + 4]
        .copy_from_slice(&((reserved >> 32) as u32).to_le_bytes());
    crate::csum::stamp_superblock_csum(format, bytes);
    Ok(())
}

#[cfg(test)]
mod tests {
    use alloc::sync::Arc;
    use block::{BlockDevice, BlockRequest, MemDisk};

    use crate::Mount;

    const IMAGE: &[u8] = include_bytes!("../../tests/mini.img");

    fn mount_with_room() -> (Arc<MemDisk<sync::TaskList>>, Mount) {
        let sectors = IMAGE.len() as u64 / 512;
        let disk = MemDisk::new(512, sectors + 256);
        disk.submit_sync(&mut BlockRequest::new_write(0, sectors as u32, IMAGE.to_vec())).unwrap();
        let mount = Mount::open(disk.clone()).unwrap();
        (disk, mount)
    }

    fn mount_with_group_room() -> (Arc<MemDisk<sync::TaskList>>, Mount) {
        let sectors = IMAGE.len() as u64 / 512;
        let disk = MemDisk::new(512, 8193 * 2 + 8192 * 2);
        disk.submit_sync(&mut BlockRequest::new_write(0, sectors as u32, IMAGE.to_vec())).unwrap();
        let mount = Mount::open(disk.clone()).unwrap();
        mount.group_extend(8193).unwrap();
        (disk, mount)
    }

    fn next_group_input() -> vfs::Ext4NewGroupInput {
        vfs::Ext4NewGroupInput { group: 1, block_bitmap: 8202, inode_bitmap: 8203,
            inode_table: 8204, blocks_count: 8192, reserved_blocks: 0 }
    }

    #[test]
    fn partial_final_group_extension_publishes_bitmap_descriptor_and_geometry_once() {
        let (disk, mount) = mount_with_room();
        let old_blocks = mount.blocks_count();
        let old_free = mount.state_free_blocks();
        let group = mount.group_count() - 1;
        let old_group_free = mount.group_desc(group).unwrap().free_clusters_count;
        let target = old_blocks + 32;

        mount.group_extend(target).unwrap();

        assert_eq!(mount.blocks_count(), target);
        assert_eq!(mount.state_free_blocks(), old_free + 32);
        assert_eq!(mount.group_desc(group).unwrap().free_clusters_count, old_group_free + 32);
        drop(mount);
        let reopened = Mount::open(disk).unwrap();
        assert_eq!(reopened.blocks_count(), target);
        assert_eq!(reopened.state_free_blocks(), old_free + 32);
        assert_eq!(reopened.group_desc(group).unwrap().free_clusters_count, old_group_free + 32);
        let mut reached_growth = false;
        for _ in 0..old_free + 1 {
            let block = reopened.alloc_block(0).unwrap();
            if block >= old_blocks { reached_growth = true; break; }
        }
        assert!(reached_growth, "allocator must consume the geometry published by resize");
    }

    #[test]
    fn group_extension_refuses_shrink_cross_group_and_device_overrun() {
        let (_, mount) = mount_with_room();
        let old = mount.blocks_count();
        assert_eq!(mount.group_extend(0), Ok(()));
        assert_eq!(mount.group_extend(old), Ok(()));
        assert_eq!(mount.group_extend(old - 1), Err(crate::MountError::BadBlock));
        assert_eq!(mount.group_extend(old + 129), Err(crate::MountError::BadBlock));
        let group_end = u64::from(mount.sb.first_data_block)
            + u64::from(mount.group_count()) * u64::from(mount.sb.blocks_per_group);
        assert_eq!(mount.group_extend(group_end + 1), Err(crate::MountError::BadBlock));
    }

    #[test]
    fn new_group_plan_owns_complete_preflight_geometry() {
        let (_, mount) = mount_with_group_room();
        let plan = mount.plan_new_group(next_group_input()).unwrap();
        assert_eq!(plan, super::NewGroupPlan { group: 1, start: 8193, end: 16385,
            block_bitmap: 8202, inode_bitmap: 8203, inode_table: 8204,
            inode_table_blocks: 32, blocks_count: 8192, free_blocks_count: 8149,
            reserved_blocks: 0, gdt_len: 128 });
    }

    #[test]
    fn new_group_plan_rejects_every_metadata_overlap_before_publication() {
        let (_, mount) = mount_with_group_room();
        let valid = next_group_input();
        let bad = [
            vfs::Ext4NewGroupInput { group: 2, ..valid },
            vfs::Ext4NewGroupInput { reserved_blocks: 2000, ..valid },
            vfs::Ext4NewGroupInput { block_bitmap: 8193, ..valid },
            vfs::Ext4NewGroupInput { inode_bitmap: valid.block_bitmap, ..valid },
            vfs::Ext4NewGroupInput { block_bitmap: valid.inode_table, ..valid },
            vfs::Ext4NewGroupInput { inode_table: 16384, ..valid },
            vfs::Ext4NewGroupInput { blocks_count: 34, ..valid },
        ];
        for input in bad {
            assert_eq!(mount.plan_new_group(input), Err(crate::MountError::BadBlock));
        }
        assert_eq!(mount.blocks_count(), 8193);
        assert_eq!(mount.group_count(), 1);
    }

    #[test]
    fn group_add_publishes_initialized_group_as_one_live_geometry() {
        let (disk, mount) = mount_with_group_room();
        let old_free = mount.state_free_blocks();
        mount.group_add(next_group_input()).unwrap();
        assert_eq!(mount.blocks_count(), 16385);
        assert_eq!(mount.group_count(), 2);
        assert_eq!(mount.state_free_blocks(), old_free + 8149);
        let descriptor = mount.group_desc(1).unwrap();
        assert_eq!(descriptor.block_bitmap, 8202);
        assert_eq!(descriptor.inode_bitmap, 8203);
        assert_eq!(descriptor.inode_table, 8204);
        assert_eq!(descriptor.free_clusters_count, 8149);
        assert_eq!(descriptor.free_inodes_count, 128);
        let allocated = mount.alloc_block(8193).unwrap();
        assert!(allocated >= 8193);
        let inode = mount.alloc_inode(1).unwrap();
        assert!(inode > 128);
        let descriptor = mount.group_desc(1).unwrap();
        assert_eq!(descriptor.free_clusters_count, 8148);
        assert_eq!(descriptor.free_inodes_count, 127);
        drop(mount);
        let reopened = Mount::open(disk).unwrap();
        assert_eq!(reopened.blocks_count(), 16385);
        assert_eq!(reopened.group_count(), 2);
        assert_eq!(reopened.group_desc(1).unwrap(), descriptor);
    }
}
