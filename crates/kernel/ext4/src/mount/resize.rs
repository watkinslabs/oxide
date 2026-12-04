use crate::{gdt, MountError};
use crate::mount::Mount;
use crate::superblock::{SB_OFF_BLOCKS_HI, SB_OFF_BLOCKS_LO, SB_OFF_FREE_BLOCKS_HI,
    SB_OFF_FREE_BLOCKS_LO, SUPERBLOCK_LEN};

impl Mount {
    /// Extend the existing final block group without creating a new group.
    /// The bitmap, descriptor, and selected superblock publish as one journal
    /// transaction; canonical metadata buffers remain the sole live owner.
    /// # C: O(block size + GDT blocks)
    pub fn group_extend(&self, target_blocks: u64) -> Result<(), MountError> {
        if self.dev.is_read_only() { return Err(MountError::ReadOnly); }
        if self.sb.has_bigalloc() { return Err(MountError::UnsupportedFeature); }
        let old_blocks = self.blocks_count();
        if target_blocks <= old_blocks { return Err(MountError::BadBlock); }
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

        // SAFETY: resize ioctl execution is sleepable process context.
        let _control = unsafe { self.ioctl_control.lock() };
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
        assert_eq!(mount.group_extend(old), Err(crate::MountError::BadBlock));
        assert_eq!(mount.group_extend(old + 129), Err(crate::MountError::BadBlock));
        let group_end = u64::from(mount.sb.first_data_block)
            + u64::from(mount.group_count()) * u64::from(mount.sb.blocks_per_group);
        assert_eq!(mount.group_extend(group_end + 1), Err(crate::MountError::BadBlock));
    }
}
