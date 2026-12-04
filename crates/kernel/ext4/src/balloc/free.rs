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
    /// A failed unpublished-resource cleanup has no persistent recovery owner.
    /// Stop admission before the enclosing handle can commit its allocations.
    /// # C: O(blocks + affected groups * block_size)
    pub(crate) fn free_unpublished_blocks(&self, blocks: &[u64]) -> Result<(), MountError> {
        if blocks.is_empty() { return Ok(()); }
        self.free_blocks_with_metadata(blocks, &[]).map_err(|error| {
            if error == MountError::JournalAborted { return error; }
            self.filesystem_error(error, crate::mount::ErrorPhase::Cleanup, crate::mount::ErrorDisposition::Abort)
        })
    }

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
        let ranges: alloc::vec::Vec<_> = extra.iter().map(|(off, bytes)| (*off, bytes.len())).collect();
        self.free_blocks_with_metadata_modify(blocks, &ranges,
            |index, slot| { slot.copy_from_slice(extra[index].1); Ok(()) })
    }

    /// Compose fresh caller-owned fields with all returned allocation bits.
    /// # C: O(blocks + affected groups * block_size + metadata bytes)
    pub(crate) fn free_blocks_with_metadata_modify(&self, blocks: &[u64], extra: &[(u64, usize)],
        modify: impl FnMut(usize, &mut [u8]) -> Result<(), MountError>) -> Result<(), MountError>
    {
        let mut plan = crate::mount::budgets::CreditPlan::new(self);
        self.plan_free_blocks(&mut plan, blocks, extra)?;
        self.run_journaled(plan.finish()?, |m| m.prepare_block_frees(blocks, extra, modify, || Some(true))).map(|_| ())
    }

    /// Decide the final shared-block release from fresh guarded owner bytes.
    /// None vetoes publication; caller may drain its captured lease after all
    /// these locks are released. False publishes the shared decrement only.
    /// # C: O(group metadata + caller ranges)
    pub(crate) fn free_block_with_metadata_if(&self, block: u64, extra: &[(u64, usize)],
        modify: impl FnMut(usize, &mut [u8]) -> Result<(), MountError>, should_free: impl Fn() -> Option<bool>)
        -> Result<bool, MountError>
    {
        let mut plan = crate::mount::budgets::CreditPlan::new(self);
        self.plan_free_blocks(&mut plan, &[block], extra)?;
        self.run_journaled(plan.finish()?, |m| m.prepare_block_frees(&[block], extra, modify, should_free))
    }

    fn prepare_block_frees(&self, blocks: &[u64], extra: &[(u64, usize)],
        mut modify: impl FnMut(usize, &mut [u8]) -> Result<(), MountError>, should_free: impl Fn() -> Option<bool>)
        -> Result<bool, MountError>
    {
        use alloc::{collections::{BTreeMap, BTreeSet}, vec::Vec};
        if blocks.is_empty() {
            return self.metadata_modify_ranges_if(extra, modify, || should_free().is_some());
        }
        let mut by_group: BTreeMap<u32, BTreeSet<u32>> = BTreeMap::new();
        for &block in blocks {
            #[cfg(not(target_os = "oxide-kernel"))]
            self.check_block_free_for_tests()?;
            let (group, cluster) = self.locate_allocation_cluster(block)?;
            by_group.entry(group).or_default().insert(cluster);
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
            for &cluster in bits {
                let index = cluster as usize;
                let mask = 1 << (index & 7);
                if bitmap[index >> 3] & mask == 0 { return Err(MountError::DoubleFree); }
                bitmap[index >> 3] &= !mask;
            }
            gd.free_clusters_count = gd.free_clusters_count.checked_add(bits.len() as u32)
                .ok_or(MountError::BadBlock)?;
            gdt::write_descriptor_counters(&mut descriptors, group, &self.sb, &gd)?;
            crate::csum::set_block_bitmap_csum(&self.sb, &mut descriptors, group, &bitmap);
            crate::csum::stamp_group_desc_csum(&self.sb, &mut descriptors, group);
            descriptor_blocks.insert(group as usize * gdt::desc_size_for(&self.sb) as usize / bs);
            bitmaps.push((group, off, bitmap));
        }
        let mut writes: Vec<(u64, &[u8])> = bitmaps.iter().map(|(_, off, bitmap)| (*off, bitmap.as_slice())).collect();
        for index in descriptor_blocks {
            writes.push((self.gdt_block_byte_offset(index as u32),
                &descriptors[index * bs..((index + 1) * bs).min(descriptors.len())]));
        }
        let mut ranges = extra.to_vec();
        ranges.extend(writes.iter().map(|(off, bytes)| (*off, bytes.len())));
        ranges.push((self.superblock_offset(), crate::superblock::SUPERBLOCK_LEN));
        let mut freed_blocks = Vec::new();
        for (&group, clusters) in &by_group {
            let first = super::group_first_block(&self.sb, group);
            let group_end = first + u64::from(self.blocks_in_group(group));
            for &cluster in clusters {
                let start = first + u64::from(cluster) * u64::from(self.sb.cluster_ratio);
                freed_blocks.extend(start..(start + u64::from(self.sb.cluster_ratio)).min(group_end));
            }
        }
        let published = self.metadata_modify_ranges_seeded_if(&ranges, &[], |index, slot| {
            if index < extra.len() { return modify(index, slot); }
            if should_free() != Some(true) { return Ok(()); }
            if let Some((_, bytes)) = writes.get(index - extra.len()) { slot.copy_from_slice(bytes); Ok(()) }
            else { self.adjust_free_count(slot, super::FreeCount::Blocks(freed_blocks.len() as i64)) }
        }, || should_free().map(|free| if free { freed_blocks.as_slice() } else { &[] }))?;
        if published && should_free() == Some(true) && self.optimize_scan() {
            for (group, _, bitmap) in bitmaps {
                self.update_group_summary(group, &bitmap, self.sb.clusters_in_group(group));
            }
        }
        if published && should_free() == Some(true) {
            let mut state = self.state.lock();
            for group in by_group.keys() { state.trimmed_groups.remove(group); }
        }
        Ok(published)
    }

    #[cfg(not(target_os = "oxide-kernel"))]
    fn check_block_free_for_tests(&self) -> Result<(), MountError> {
        if self.faults.next_free_block.swap(false, Ordering::AcqRel) {
            self.faults.free_failures.fetch_add(1, Ordering::AcqRel);
            return Err(MountError::BlockIo);
        }
        let left = self.faults.free_block_after.load(Ordering::Acquire);
        if left != 0 && self.faults.free_block_after.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.faults.free_failures.fetch_add(1, Ordering::AcqRel);
            return Err(MountError::BlockIo);
        }
        Ok(())
    }
}
