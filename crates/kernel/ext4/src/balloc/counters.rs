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
        let off = crate::mount::gdt_block_byte_offset_for(&self.sb, index as u32);
        (off, &gdt[index * bs..((index + 1) * bs).min(gdt.len())])
    }

    /// Acquire and prepare the bitmap, descriptor and free counter before any
    /// of the three becomes visible. Caller owns the group and descriptor locks.
    pub(crate) fn publish_allocation(&self, group: u32, gdt: &[u8], bitmap_offset: u64,
        bitmap: &[u8], delta: FreeCount, inode: Option<(u64, &[u8])>) -> Result<(), MountError>
    {
        use crate::jbd2::StagedBlock;
        let bs = u64::from(self.sb.block_size);
        let (gd_off, gd) = self.gdt_slot(group, gdt);
        let sb_off = crate::superblock::SUPERBLOCK_OFFSET;
        let extra = inode.unwrap_or((0, &[]));
        let len = if inode.is_some() { 4 } else { 3 };
        let mut lbas = [bitmap_offset / bs, gd_off / bs, sb_off / bs, extra.0 / bs];
        let lbas = &mut lbas[..len];
        lbas.sort_unstable();
        if lbas.windows(2).any(|w| w[0] == w[1]) { return Err(MountError::BadBlock); }
        let _guards = self.metadata_write_guards_for_lbas(lbas);
        let mut staged = Vec::with_capacity(len);
        let updates = [(bitmap_offset, bitmap), (gd_off, gd), (sb_off, &[][..]), extra];
        for &(off, data) in &updates[..len] {
            #[cfg(not(target_os = "oxide-kernel"))]
            if self.should_fail_metadata_write_for_tests() { return Err(MountError::BlockIo); }
            let lba = off / bs;
            let inner = (off % bs) as usize;
            let mut image = if data.len() == bs as usize && inner == 0 {
                data.to_vec()
            } else {
                let mut image = self.read_metadata_block(lba)?;
                image[inner..inner + data.len()].copy_from_slice(data);
                image
            };
            if off == sb_off {
                self.adjust_free_count(&mut image[inner..inner + crate::superblock::SUPERBLOCK_LEN], delta)?;
            }
            staged.push(StagedBlock { target_lba: lba, data: image });
        }
        self.publish_prepared_metadata(staged)
    }

    fn adjust_free_count(&self, sb_buf: &mut [u8], delta: FreeCount) -> Result<(), MountError> {
        match delta {
            FreeCount::Blocks(delta) => {
                let lo = u32::from_le_bytes(sb_buf[SB_OFF_FREE_BLOCKS_LO..SB_OFF_FREE_BLOCKS_LO+4].try_into().unwrap());
                let hi = u32::from_le_bytes(sb_buf[SB_OFF_FREE_BLOCKS_HI..SB_OFF_FREE_BLOCKS_HI+4].try_into().unwrap());
                let old = u64::from(lo) | (u64::from(hi) << 32);
                let next = old.checked_add_signed(delta).filter(|n| *n <= self.sb.blocks_count()).ok_or(MountError::BadBlock)?;
                sb_buf[SB_OFF_FREE_BLOCKS_LO..SB_OFF_FREE_BLOCKS_LO+4].copy_from_slice(&(next as u32).to_le_bytes());
                sb_buf[SB_OFF_FREE_BLOCKS_HI..SB_OFF_FREE_BLOCKS_HI+4].copy_from_slice(&((next >> 32) as u32).to_le_bytes());
            }
            FreeCount::Inodes(delta) => {
                let off = crate::superblock::SB_OFF_FREE_INODES;
                let old = u32::from_le_bytes(sb_buf[off..off+4].try_into().unwrap());
                let next = old.checked_add_signed(delta).filter(|n| *n <= self.sb.inodes_count).ok_or(MountError::BadBlock)?;
                sb_buf[off..off+4].copy_from_slice(&next.to_le_bytes());
            }
        }
        crate::csum::stamp_superblock_csum(&self.sb, sb_buf);
        Ok(())
    }
}
