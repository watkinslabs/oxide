// Byte-range zeroing over physically allocated extents. Aligned ZERO_RANGE
// blocks change mapping state without writing their contents.

use crate::inode::{self, Inode};
use crate::mount::{Mount, MountError};

impl Mount {
    /// Preserve bytes outside the request in a partially covered initialized
    /// block. A hole or unwritten block already supplies zeros.
    pub(super) fn zero_block_part(&self, inode: &Inode, pos: u64, count: u64)
        -> Result<(), MountError>
    {
        if count == 0 { return Ok(()); }
        let bs = self.sb.block_size as u64;
        let logical = (pos / bs) as u32;
        let physical = match self.resolve_pblock_run(inode, logical) {
            Ok((block, _)) => block,
            Err(MountError::NotFound) => return Ok(()),
            Err(e) => return Err(e),
        };
        let mut data = self.read_metadata_block(physical)?;
        let start = (pos % bs) as usize;
        data[start..start + count as usize].fill(0);
        self.write_data_byte_range(self.inode_data_mode(inode.mode, inode.i_flags), physical * bs, &data)
    }

    /// Zero partial blocks and update the aligned extent mappings. # C: O(blocks + extent-tree size)
    pub fn zero_range_inode(&self, ino: u32, offset: u64, len: u64, keep_size: bool, write_zeroes: bool)
        -> Result<(), MountError>
    {
        if len == 0 { return Ok(()); }
        let end = offset.checked_add(len).ok_or(MountError::Inode(inode::InodeError::BadLen))?;
        let bs = self.sb.block_size as u64;
        self.run_journaled(|m| {
            let original = m.read_inode(ino)?;
            if original.i_flags & (inode::EXT4_EXTENTS_FL | inode::EXT4_INLINE_DATA_FL) == 0 {
                return Err(MountError::NotExtents);
            }
            m.fallocate_inner(ino, offset, len, keep_size, None)?;
            let inode = m.read_inode(ino)?;
            let first = offset.div_ceil(bs);
            let after = end / bs;
            let left_end = end.min(first * bs);
            m.zero_block_part(&inode, offset, left_end - offset)?;
            let right = left_end.max(after * bs);
            m.zero_block_part(&inode, right, end - right)?;
            if first >= after { return Ok(()); }
            if write_zeroes {
                // Initialized mappings must contain actual zeros on media.
                for run in m.collect_phys_extents(&inode.i_block)? {
                    let start = first.max(u64::from(run.logical));
                    let stop = after.min(u64::from(run.logical) + u64::from(run.len));
                    if start < stop {
                        m.zero_extent_blocks(&inode, run.phys + start - u64::from(run.logical), (stop - start) as u32)?;
                    }
                }
            }
            let count = u32::try_from(after - first).map_err(|_| MountError::Inode(inode::InodeError::BadLen))?;
            m.set_extent_state(ino, &[(first as u32, count)], !write_zeroes)
        })
    }
}
