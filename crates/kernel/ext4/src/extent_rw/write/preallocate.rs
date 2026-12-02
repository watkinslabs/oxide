use alloc::{vec, vec::Vec};
use crate::extent_rw::collect::PhysRun;
use crate::rootfs::framecache::Ext4FrameStore;
use crate::inode::{self, Inode};
use crate::{Mount, MountError};
use crate::extent_rw::delalloc::Conversion;
use super::{reserve_hole_runs, take_reserved};

fn uses_indirect_blocks(inode: &Inode) -> bool {
    inode.i_flags & (inode::EXT4_EXTENTS_FL | inode::EXT4_INLINE_DATA_FL) == 0
}

impl Mount {
    /// Conversion of an inline inode needs at most one data block, the inode,
    /// its allocation group and quota. A granted block may need error cleanup.
    pub(in crate::extent_rw) fn convert_range_inline(&self, raw: &Inode, conversion: Option<&Conversion<'_>>)
        -> Result<(), MountError>
    {
        let mut plan = crate::mount::budgets::CreditPlan::new(self);
        plan.add_inode(raw.ino)?;
        plan.add_unknown_metadata(1)?;
        plan.add_unknown_allocation_groups(1)?;
        plan.add_revokes(1)?;
        self.plan_inode_quota(&mut plan, raw.ino)?;
        self.run_journaled(plan.finish()?, |m| {
            m.convert_inline_data_claimed(raw.ino, raw, 0, &[], conversion)?;
            conversion.map_or(Ok(()), Conversion::finish_quota)
        })
    }

    /// Read the layout before fallocate may check growth or reserve blocks.
    /// Inline data can be converted to extents. Indirect pointers cannot
    /// represent unwritten blocks. # C: O(1) inode read
    pub(crate) fn preallocation_inode(&self, ino: u32) -> Result<Inode, MountError> {
        let inode = self.read_inode(ino)?;
        if uses_indirect_blocks(&inode) {
            return Err(MountError::NotExtents);
        }
        Ok(inode)
    }

    /// Preallocate unwritten extents, preserving EOF when requested.
    /// # C: O(file growth)
    pub fn fallocate_inode(&self, ino: u32, offset: u64, len: u64, keep_size: bool) -> Result<(), MountError> {
        self.preallocate_extents(self.preallocation_inode(ino)?, offset, len, keep_size, None)
    }

    /// DAX writes can allocate initialized indirect blocks or unwritten extents.
    /// Allocation never publishes EOF: persistent stores and the extension
    /// finalizer own that boundary.
    /// # C: O(blocks in range × mapping depth)
    #[cfg(any(target_os = "oxide-kernel", test))]
    pub(crate) fn prepare_dax_blocks(&self, ino: u32, offset: u64, len: u64) -> Result<(), MountError> {
        let inode = self.read_inode(ino)?;
        if !uses_indirect_blocks(&inode) { return self.preallocate_extents(inode, offset, len, true, None); }
        let end = offset.checked_add(len).ok_or(MountError::BadBlock)?;
        let mut pos = offset;
        while pos < end {
            let (after, credits) = self.allocation_window(ino, pos, end)?;
            self.run_journaled(credits, |mount| mount.prepare_legacy_blocks(ino, pos, after - pos, true, None))?;
            pos = after;
        }
        Ok(())
    }

    /// Publish the completed DAX prefix and retire every mapping after it.
    /// The truncate owner also removes the linked orphan only after the new
    /// durable EOF and tail retirement are complete.
    /// # C: O(failed-tail extents + journal I/O)
    #[cfg(any(target_os = "oxide-kernel", test))]
    pub(crate) fn finish_dax_extension(&self, ino: u32, planned_end: u64, completed_end: u64)
        -> Result<(), MountError>
    {
        if completed_end > planned_end { return Err(MountError::BadBlock); }
        self.truncate_file_inode(ino, planned_end, completed_end, None).map(|_| ())
    }

    /// Use one leaf-sized batch at most, shrinking before mutation to respect
    /// the loaded journal's descriptor/revoke format and capacity.
    fn allocation_window(&self, ino: u32, pos: u64, end: u64)
        -> Result<(u64, crate::JournalCredits), MountError>
    {
        let bs = u64::from(self.sb.block_size);
        let start = pos / bs;
        let limit = u64::from(crate::csum::extent_block_max(&self.sb, bs as usize));
        let mut count = (end.div_ceil(bs) - start).min(limit);
        loop {
            let after = end.min((start + count) * bs);
            let bytes = usize::try_from(after - pos).map_err(|_| MountError::BadBlock)?;
            let credits = if self.has_data_journal() { self.write_credits(ino, pos, bytes)? }
                else { crate::JournalCredits::ZERO };
            if self.journal_request_fits(credits)? { return Ok((after, credits)); }
            if count <= 1 { return Err(MountError::NoSpace); }
            count = count.div_ceil(2);
        }
    }

    pub(crate) fn preallocate_extents(&self, mut current: Inode, offset: u64, len: u64, keep_size: bool,
        frames: Option<(&Ext4FrameStore, &sched::rwsem::RwSemReadGuard<'_, ()>)>) -> Result<(), MountError> {
        if len == 0 { return Ok(()); }
        let bad = MountError::Inode(inode::InodeError::BadLen);
        let end = offset.checked_add(len).ok_or(bad)?;
        let ino = current.ino;
        let bs = u64::from(self.sb.block_size);
        if end.div_ceil(bs) > 1u64 << 32 { return Err(bad); }
        if current.i_flags & inode::EXT4_INLINE_DATA_FL != 0 {
            let transfer = frames.map(|(store, guard)| Conversion::new(self, store, guard));
            self.convert_range_inline(&current, transfer.as_ref())?;
            current = self.read_inode(ino)?;
        }
        let mut pos = offset;
        while pos < end {
            let first = pos / bs;
            let header = inode::parse_extent_header(&current.i_block)?;
            let entries = self.leaf_extents_for_insert(&current.i_block, &header, first as u32)?;
            if let Some(e) = entries.iter().find(|e| u64::from(e.block) <= first
                && first < u64::from(e.block) + u64::from(e.real_len())) {
                pos = end.min((u64::from(e.block) + u64::from(e.real_len())) * bs);
                continue;
            }
            // The next mapped key can be in a different leaf. It bounds the
            // allocation grant, so no reserved block aliases an existing mapping.
            let next = self.extent_leaf_window(&current, first..end.div_ceil(bs), false)?;
            let gap_end = next.map_or(end, |keys| end.min(keys.start * bs));
            let (after, credits) = self.allocation_window(ino, pos, gap_end)?;
            let scope = self.begin_journal(credits)?;
            let neighbors: Vec<_> = entries.iter().map(PhysRun::of).collect();
            let transfer = frames.map(|(store, guard)| Conversion::new(self, store, guard));
            let result = self.preallocate_hole(current, first as u32, ((after - 1) / bs) as u32,
                if keep_size { current.size } else { current.size.max(after) }, &neighbors, transfer.as_ref())
                .and_then(|_| transfer.as_ref().map_or(Ok(()), Conversion::finish_quota));
            drop(transfer);
            scope.finish(result)?;
            pos = after;
            if pos < end { current = self.read_inode(ino)?; }
        }
        if !keep_size && self.read_inode(ino)?.size < end { self.set_inode_size(ino, end)?; }
        Ok(())
    }

    /// The caller identified a single logical hole under mapping exclusion.
    /// No complete tree snapshot or per-block presence walks are necessary.
    fn preallocate_hole(&self, current: Inode, first_lb: u32, last_lb: u32, size: u64,
        neighbors: &[PhysRun], conversion: Option<&Conversion<'_>>) -> Result<(), MountError> {
        let ino = current.ino;
        let old_size = current.size;
        let mut allocated = Vec::new();
        let (mut inode_bytes, inode_byte_off) = self.read_inode_bytes(ino)?;
        let reserved = reserve_hole_runs(self, first_lb, last_lb, neighbors, ino, old_size, false, conversion)?;
        let mut reserved_at = vec![0usize; reserved.len()];
        for lb in first_lb..=last_lb {
            let physical = take_reserved(&reserved, &mut reserved_at, lb);
            let result = physical.ok_or(MountError::BadBlock).and_then(
                |(block, _, _, _, _, charge, cleanup)| {
                self.map_unwritten_block_inner_with_charge(ino, &mut inode_bytes, inode_byte_off,
                    lb, size, Some(block), charge, cleanup).map(|_| ())
            });
            if let Err(error) = result {
                let rollback = self.rollback_allocated_logical_blocks(ino, old_size, &allocated);
                for (run, used) in reserved.iter().zip(reserved_at) {
                    self.free_unpublished_blocks(&run.blocks[used..])?;
                }
                rollback?;
                return Err(error);
            }
            allocated.push(lb);
        }
        Ok(())
    }
}
