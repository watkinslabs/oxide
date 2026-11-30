//! Claim physical blocks whose addresses are fixed by a reservation or a redo record.
use crate::{gdt, Mount, MountError};

impl Mount {
    pub(crate) fn set_assigned_blocks(&self, start: u64, count: u32, assigned: bool) -> Result<u32, MountError> {
        self.update_assigned_blocks(start, count, assigned, |_| {})
    }

    pub(crate) fn update_assigned_blocks(&self, mut start: u64, mut count: u32, assigned: bool,
        mut changed_bit: impl FnMut(u64)) -> Result<u32, MountError> {
        self.check_inode_blocks(start, u64::from(count))?;
        let mut changed = 0;
        while count != 0 {
            let (group, first) = self.locate_block(start)?;
            let len = count.min(self.sb.blocks_per_group - first);
            let lock = self.group_lock(group);
            // SAFETY: the allocation-group lock precedes the descriptor lock in process context.
            let _group = unsafe { lock.lock() };
            // SAFETY: this sleepable descriptor owner is acquired without a spinlock.
            let _gdt = unsafe { self.gdt_lock.lock() };
            let mut descriptors = self.read_gdt_bytes()?;
            let mut gd = gdt::parse_descriptor(&descriptors, group, &self.sb)?;
            let off = gd.block_bitmap * u64::from(self.sb.block_size);
            let mut disk = if gdt::block_uninit(&descriptors, group, &self.sb) {
                super::init_block_bitmap_for_group(&self.sb, &descriptors, group)?
            } else {
                let bytes = self.read_meta_byte_range(off, self.sb.block_size as usize)?;
                if !crate::csum::verify_block_bitmap_csum_at(&self.sb, &descriptors, group, &bytes) {
                    return Err(MountError::BadChecksum);
                }
                bytes
            };
            let mut changed_bits = alloc::vec::Vec::new();
            for bit in first..first + len {
                let mask = 1 << (bit & 7);
                let byte = &mut disk[(bit / 8) as usize];
                if (*byte & mask != 0) != assigned {
                    if assigned && self.state.lock().pending_frees.contains(start + u64::from(bit - first)) {
                        return Err(MountError::BadBlock);
                    }
                    if assigned { *byte |= mask; } else { *byte &= !mask; }
                    changed_bits.push(start + u64::from(bit - first));
                }
            }
            let used = changed_bits.len() as u32;
            if used != 0 {
                gd.free_blocks_count = if assigned { gd.free_blocks_count.checked_sub(used) }
                    else { gd.free_blocks_count.checked_add(used) }.ok_or(MountError::BadBlock)?;
                gdt::write_descriptor_counters(&mut descriptors, group, &self.sb, &gd)?;
                crate::csum::set_block_bitmap_csum(&self.sb, &mut descriptors, group, &disk);
                gdt::on_block_allocated(&mut descriptors, group, &self.sb);
                crate::csum::stamp_group_desc_csum(&self.sb, &mut descriptors, group);
                let delta = if assigned { -i64::from(used) } else { i64::from(used) };
                self.publish_allocation(group, &descriptors, off, &disk, super::FreeCount::Blocks(delta), None)?;
                if !assigned {
                    let mut state = self.state.lock();
                    if state.shadow.is_some() {
                        for &block in &changed_bits { state.pending_frees.insert(block..block + 1); }
                    }
                }
                for block in changed_bits { changed_bit(block); }
                self.publish_group_bitmap(group, off, disk);
                changed += used;
            }
            start += u64::from(len);
            count -= len;
        }
        Ok(changed)
    }
}
