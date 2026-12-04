use alloc::vec::Vec;
use crate::{gdt, Mount, MountError};
use crate::superblock::{SB_OFF_FREE_BLOCKS_LO, SB_OFF_FREE_BLOCKS_HI};

#[derive(Clone, Copy)]
pub(crate) enum FreeCount {
    Blocks(i64),
    Inodes(i32),
}

impl Mount {
    /// Stage a descriptor's containing filesystem block from the canonical
    /// metadata image. Callers must hold the relevant group/GDT ownership.
    /// # C: O(block_size)
    pub(crate) fn persist_gdt_slot_bytes_meta(&self, group: u32, gdt: &[u8]) -> Result<(), MountError> {
        let (off, slice) = self.gdt_slot(group, gdt);
        self.metadata_write(off, slice)
    }

    fn gdt_slot<'a>(&self, group: u32, gdt: &'a [u8]) -> (u64, &'a [u8]) {
        let bs = self.sb.block_size as usize;
        let index = group as usize * gdt::desc_size_for(&self.sb) as usize / bs;
        let off = self.gdt_block_byte_offset(index as u32);
        (off, &gdt[index * bs..((index + 1) * bs).min(gdt.len())])
    }

    /// Acquire and prepare the bitmap, descriptor and free counter before any
    /// of the three becomes visible. Caller owns the group and descriptor locks.
    pub(crate) fn publish_allocation(&self, group: u32, gdt: &[u8], bitmap_offset: u64,
        bitmap: &[u8], delta: FreeCount, inode: Option<(u64, &[u8])>) -> Result<(), MountError>
    {
        match inode {
            Some((off, bytes)) => self.publish_allocation_with_ranges(group, gdt, bitmap_offset, bitmap, delta,
                &[(off, bytes.len())], |_, slot| { slot.copy_from_slice(bytes); Ok(()) }),
            None => self.publish_allocation_with_ranges(group, gdt, bitmap_offset, bitmap, delta,
                &[], |_, _| Ok(())),
        }
    }

    pub(crate) fn publish_allocation_bounded(&self, group: u32, gdt: &[u8], bitmap_offset: u64,
        bitmap: &[u8], delta: FreeCount, limit: u64, inode_limit: u32) -> Result<(), MountError>
    {
        self.publish_allocation_change_bounded(group, gdt, bitmap_offset, bitmap, delta,
            &[], |_, _| Ok(()), &[], limit, inode_limit)
    }

    /// Compose caller-owned metadata with the bitmap, descriptor and free
    /// counter before any allocation change becomes visible. Extra ranges may
    /// share those blocks; their mutations observe the adjusted counters.
    /// # C: O(N log N + touched blocks * block_size)
    pub(crate) fn publish_allocation_with_ranges(&self, group: u32, gdt: &[u8], bitmap_offset: u64,
        bitmap: &[u8], delta: FreeCount, extra: &[(u64, usize)],
        modify: impl FnMut(usize, &mut [u8]) -> Result<(), MountError>) -> Result<(), MountError>
    {
        self.publish_allocation_change(group, gdt, bitmap_offset, bitmap, delta, extra, modify, &[])
    }

    pub(super) fn publish_allocation_change(&self, group: u32, gdt: &[u8], bitmap_offset: u64,
        bitmap: &[u8], delta: FreeCount, extra: &[(u64, usize)],
        modify: impl FnMut(usize, &mut [u8]) -> Result<(), MountError>, freed: &[u64]) -> Result<(), MountError>
    {
        self.publish_allocation_change_bounded(group, gdt, bitmap_offset, bitmap, delta, extra,
            modify, freed, self.sb.blocks_count(), self.sb.inodes_count)
    }

    fn publish_allocation_change_bounded(&self, group: u32, gdt: &[u8], bitmap_offset: u64,
        bitmap: &[u8], delta: FreeCount, extra: &[(u64, usize)],
        mut modify: impl FnMut(usize, &mut [u8]) -> Result<(), MountError>, freed: &[u64],
        limit: u64, inode_limit: u32) -> Result<(), MountError>
    {
        let (gd_off, gd) = self.gdt_slot(group, gdt);
        let sb_off = self.superblock_offset();
        let bs = u64::from(self.sb.block_size);
        let mut owners = [bitmap_offset / bs, gd_off / bs, sb_off / bs];
        owners.sort_unstable();
        if owners.windows(2).any(|pair| pair[0] == pair[1]) { return Err(MountError::BadBlock); }
        let mut ranges = Vec::with_capacity(3 + extra.len());
        ranges.extend_from_slice(&[(bitmap_offset, bitmap.len()), (gd_off, gd.len()),
            (sb_off, crate::superblock::SUPERBLOCK_LEN)]);
        ranges.extend_from_slice(extra);
        let seeds = [(bitmap_offset, bitmap), (gd_off, gd)];
        self.metadata_modify_ranges_seeded_bounded_if(&ranges, &seeds, limit, |index, slot| {
            match index {
                0 => { if bitmap.len() as u64 != bs { slot.copy_from_slice(bitmap); } Ok(()) },
                1 => { if gd.len() as u64 != bs { slot.copy_from_slice(gd); } Ok(()) },
                2 => self.adjust_free_count_bounded(slot, delta, limit, inode_limit),
                _ => modify(index - 3, slot),
            }
        }, || Some(freed)).map(|_| ())
    }

    pub(super) fn adjust_free_count(&self, sb_buf: &mut [u8], delta: FreeCount) -> Result<(), MountError> {
        self.adjust_free_count_bounded(sb_buf, delta, self.sb.blocks_count(), self.sb.inodes_count)
    }

    fn adjust_free_count_bounded(&self, sb_buf: &mut [u8], delta: FreeCount, blocks: u64,
        inodes: u32)
        -> Result<(), MountError>
    {
        match delta {
            FreeCount::Blocks(delta) => {
                let lo = u32::from_le_bytes(sb_buf[SB_OFF_FREE_BLOCKS_LO..SB_OFF_FREE_BLOCKS_LO+4].try_into().unwrap());
                let hi = u32::from_le_bytes(sb_buf[SB_OFF_FREE_BLOCKS_HI..SB_OFF_FREE_BLOCKS_HI+4].try_into().unwrap());
                let old = u64::from(lo) | (u64::from(hi) << 32);
                let next = old.checked_add_signed(delta).filter(|n| *n <= blocks).ok_or(MountError::BadBlock)?;
                sb_buf[SB_OFF_FREE_BLOCKS_LO..SB_OFF_FREE_BLOCKS_LO+4].copy_from_slice(&(next as u32).to_le_bytes());
                sb_buf[SB_OFF_FREE_BLOCKS_HI..SB_OFF_FREE_BLOCKS_HI+4].copy_from_slice(&((next >> 32) as u32).to_le_bytes());
            }
            FreeCount::Inodes(delta) => {
                let off = crate::superblock::SB_OFF_FREE_INODES;
                let old = u32::from_le_bytes(sb_buf[off..off+4].try_into().unwrap());
                let next = old.checked_add_signed(delta).filter(|n| *n <= inodes).ok_or(MountError::BadBlock)?;
                sb_buf[off..off+4].copy_from_slice(&next.to_le_bytes());
            }
        }
        crate::csum::stamp_superblock_csum(&self.sb, sb_buf);
        Ok(())
    }
}
