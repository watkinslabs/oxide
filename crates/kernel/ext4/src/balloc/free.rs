// Freeing a block, and handing it back to the device.
//
// `-o discard` is what makes the second half exist: without it a filesystem
// that frees a block leaves the device believing those contents still matter,
// which on flash costs write amplification for the life of the block.

use crate::gdt;
use crate::mount::{Mount, MountError};
#[cfg(not(target_os = "oxide-kernel"))]
use core::sync::atomic::Ordering;

impl Mount {
    /// Free a block previously returned by `alloc_block`. Clears
    /// the bitmap bit + bumps both counters. Wraps in a journal
    /// scope. `DoubleFree` if the bit was already clear.
    /// # C: O(block_size) within one group
    pub fn free_block(&self, phys_blk: u64) -> Result<(), MountError> {
        self.free_block_with_inode(phys_blk, None)
    }

    /// A tree contraction removes its parent reference and frees the former
    /// leaf in one publication, once both updates have been prepared.
    pub(crate) fn free_block_with_inode(&self, phys_blk: u64, inode: Option<(u64, &[u8])>) -> Result<(), MountError> {
        let extra: alloc::vec::Vec<_> = inode.into_iter().collect();
        self.free_blocks_with_metadata(&[phys_blk], &extra)
    }

    /// Prepare all returned bitmap bits and their detached mapping together.
    /// Only the existing metadata publication owner makes them visible.
    /// # C: O(blocks + affected groups * block_size + metadata bytes)
    pub(crate) fn free_blocks_with_metadata(&self, blocks: &[u64], extra: &[(u64, &[u8])]) -> Result<(), MountError> {
        let result = self.run_journaled(|m| m.prepare_block_frees(blocks, extra));
        if result.is_ok() && self.behaviour().discard {
            for &block in blocks { self.issue_discard(block); }
        }
        result
    }

    /// Hand one freed filesystem block back to the device (`-o discard`).
    ///
    /// A device advertising no discard limit is not asked — an unsupported
    /// operation is not a capability probe. Failure is dropped on purpose: the
    /// block IS free, the trim is an optimisation, and turning a device's
    /// refusal into a failed `unlink` would be the worse answer. That is also
    /// what the reference does with the one error it expects here.
    /// # C: O(1) submission
    fn issue_discard(&self, phys_blk: u64) {
        if !self.dev.supports_discard() { return; }
        let dev_bs = self.dev.block_size() as u64;
        if dev_bs == 0 { return; }
        let fs_bs = self.sb.block_size as u64;
        // The filesystem block is addressed in device sectors. One smaller than
        // a sector covers no whole sector of its own, so trimming it would
        // reach a neighbouring block's live data.
        if fs_bs < dev_bs { return; }
        let per_fs_block = fs_bs / dev_bs;
        let mut req = block::BlockRequest::new_discard(phys_blk * per_fs_block, per_fs_block as u32);
        let _ = self.dev.submit_sync(&mut req);
    }

    fn prepare_block_frees(&self, blocks: &[u64], extra: &[(u64, &[u8])]) -> Result<(), MountError> {
        use alloc::{collections::{BTreeMap, BTreeSet}, vec::Vec};
        let mut by_group: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
        for &block in blocks {
            #[cfg(not(target_os = "oxide-kernel"))]
            self.check_block_free_for_tests()?;
            let (group, bit) = self.locate_block(block)?;
            by_group.entry(group).or_default().push(bit);
        }
        let locks: Vec<_> = by_group.keys().map(|&group| self.group_lock(group)).collect();
        // SAFETY: block-free preparation acquires group owners in ascending
        // group order before the descriptor owner, with no spinlock held.
        let _groups: Vec<_> = locks.iter().map(|lock| unsafe { lock.lock() }).collect();
        // SAFETY: the descriptor owner follows all group owners in process context.
        let _descriptors = unsafe { self.gdt_lock.lock() };
        let bs = self.sb.block_size as usize;
        let mut descriptors = self.read_gdt_bytes()?;
        let mut bitmaps = Vec::with_capacity(by_group.len());
        let mut descriptor_blocks = BTreeSet::new();
        for (&group, bits) in &by_group {
            let mut gd = gdt::parse_descriptor(&descriptors, group, &self.sb)?;
            let off = gd.block_bitmap * bs as u64;
            let mut bitmap = self.read_metadata_block(gd.block_bitmap)?;
            if !crate::csum::verify_block_bitmap_csum_at(&self.sb, &descriptors, group, &bitmap) {
                return Err(MountError::BadChecksum);
            }
            for &bit in bits {
                let index = bit as usize;
                let mask = 1 << (index & 7);
                if bitmap[index >> 3] & mask == 0 { return Err(MountError::DoubleFree); }
                bitmap[index >> 3] &= !mask;
            }
            gd.free_blocks_count = gd.free_blocks_count.checked_add(bits.len() as u32).ok_or(MountError::BadBlock)?;
            gdt::write_descriptor_counters(&mut descriptors, group, &self.sb, &gd)?;
            crate::csum::set_block_bitmap_csum(&self.sb, &mut descriptors, group, &bitmap);
            crate::csum::stamp_group_desc_csum(&self.sb, &mut descriptors, group);
            descriptor_blocks.insert(group as usize * gdt::desc_size_for(&self.sb) as usize / bs);
            bitmaps.push((group, off, bitmap));
        }
        let mut writes: Vec<(u64, &[u8])> = bitmaps.iter().map(|(_, off, bitmap)| (*off, bitmap.as_slice())).collect();
        for index in descriptor_blocks {
            writes.push((crate::mount::gdt_block_byte_offset_for(&self.sb, index as u32),
                &descriptors[index * bs..((index + 1) * bs).min(descriptors.len())]));
        }
        writes.extend_from_slice(extra);
        let mut ranges: Vec<_> = writes.iter().map(|(off, bytes)| (*off, bytes.len())).collect();
        ranges.push((crate::superblock::SUPERBLOCK_OFFSET, crate::superblock::SUPERBLOCK_LEN));
        self.metadata_modify_ranges(&ranges, |index, slot| {
            if let Some((_, bytes)) = writes.get(index) { slot.copy_from_slice(bytes); Ok(()) }
            else { self.adjust_free_count(slot, super::FreeCount::Blocks(blocks.len() as i64)) }
        })?;
        for (group, off, bitmap) in bitmaps { self.publish_group_bitmap(group, off, bitmap); }
        Ok(())
    }

    #[cfg(not(target_os = "oxide-kernel"))]
    fn check_block_free_for_tests(&self) -> Result<(), MountError> {
        if self.faults.next_free_block.swap(false, Ordering::AcqRel) { return Err(MountError::BlockIo); }
        let left = self.faults.free_block_after.load(Ordering::Acquire);
        if left != 0 && self.faults.free_block_after.fetch_sub(1, Ordering::AcqRel) == 1 {
            return Err(MountError::BlockIo);
        }
        Ok(())
    }
}
