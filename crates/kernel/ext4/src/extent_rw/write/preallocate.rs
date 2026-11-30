use alloc::vec;
use crate::inode::{self, Inode};
use crate::{Mount, MountError};
use crate::extent_rw::delalloc::Conversion;
use super::{reserve_hole_runs, take_reserved};

fn uses_indirect_blocks(inode: &Inode) -> bool {
    inode.i_flags & (inode::EXT4_EXTENTS_FL | inode::EXT4_INLINE_DATA_FL) == 0
}

impl Mount {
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
        self.run_journaled(|m| m.preallocate_extents(m.preallocation_inode(ino)?, offset, len, keep_size, None))
    }

    /// DAX writes can allocate initialized indirect blocks or unwritten extents.
    /// # C: O(blocks in range × mapping depth)
    #[cfg(target_os = "oxide-kernel")]
    pub(crate) fn prepare_dax_blocks(&self, ino: u32, offset: u64, len: u64, keep_size: bool) -> Result<(), MountError> {
        self.run_journaled(|m| {
            let inode = m.read_inode(ino)?;
            if uses_indirect_blocks(&inode) {
                return m.prepare_legacy_blocks(ino, offset, len, keep_size, None);
            }
            m.preallocate_extents(inode, offset, len, keep_size, None)
        })
    }

    pub(crate) fn preallocate_extents(&self, mut current: Inode, offset: u64, len: u64, keep_size: bool,
        conversion: Option<&Conversion<'_>>) -> Result<(), MountError> {
        if len == 0 { return Ok(()); }
        let end = offset.checked_add(len).ok_or(MountError::Inode(inode::InodeError::BadLen))?;
        let ino = current.ino;
        if current.i_flags & inode::EXT4_INLINE_DATA_FL != 0 {
            self.convert_inline_data_claimed(ino, &current, 0, &[], conversion)?;
            current = self.read_inode(ino)?;
        }
        let old_size = current.size;
        let bs = self.sb.block_size as u64;
        let first_lb64 = offset / bs;
        let last_lb64 = (end - 1) / bs;
        if first_lb64 > u32::MAX as u64 || last_lb64 > u32::MAX as u64 {
            return Err(MountError::Inode(inode::InodeError::BadLen));
        }
        let first_lb = first_lb64 as u32;
        let last_lb = last_lb64 as u32;
        let final_size = if keep_size { old_size } else { core::cmp::max(old_size, end) };

        // Unwritten mappings supply zeros without writing the backing blocks.
        let mut allocated = alloc::vec::Vec::new();
        // Reserve the holes together so existing mappings do not trigger
        // separate allocation scans.
        let (mut inode_bytes, inode_byte_off) = self.read_inode_bytes(ino)?;
        let initial = inode::Inode::parse(&inode_bytes, &self.sb)?;
        let extents = self.collect_phys_extents(&initial.i_block)?;
        let reserved = reserve_hole_runs(self, first_lb, last_lb, &extents, ino, old_size, false, conversion)?;
        let mut reserved_at = vec![0usize; reserved.len()];
        for lb in first_lb..=last_lb {
            // `insert_logical_block_with_inode_bytes` updates this image
            // after each successful mapping. Keep extent membership local
            // to the request instead of issuing one inode-table read per
            // block (the old loop made fallocate O(N) metadata reads).
            let inode = inode::Inode::parse(&inode_bytes, &self.sb)?;
            let was_mapped = self.collect_phys_extents(&inode.i_block)?
                .iter()
                .any(|r| lb >= r.logical && lb < r.logical + r.len);
            let visible_size = core::cmp::max(inode.size, (lb as u64 + 1) * bs);
            let physical = if was_mapped { None } else {
                take_reserved(&reserved, &mut reserved_at, lb).map(|(block, _, _, _)| block)
            };
            if let Err(e) = self.map_unwritten_block_inner_with_inode_bytes(
                ino, &mut inode_bytes, inode_byte_off, lb, visible_size, physical) {
                let _ = self.rollback_allocated_logical_blocks(ino, old_size, initial.i_blocks as u32, &allocated);
                for (idx, run) in reserved.iter().enumerate() {
                    for &block in run.blocks.iter().skip(reserved_at[idx]) {
                        let _ = self.free_block(block);
                    }
                }
                return Err(e);
            }
            if !was_mapped { allocated.push(lb); }
        }
        if let Err(e) = self.set_inode_size(ino, final_size) {
            let _ = self.rollback_allocated_logical_blocks(ino, old_size, initial.i_blocks as u32, &allocated);
            return Err(e);
        }
        Ok(())
    }
}
