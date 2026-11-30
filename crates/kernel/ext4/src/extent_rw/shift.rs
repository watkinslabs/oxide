// Range shifts prepare only affected suffix paths, preserving untouched
// prefix nodes. Mapping, size and returned bitmap bits publish together.
// plan owns the pure leaf-run transforms; punch owns shared tree publication.

pub(super) mod plan;

use crate::inode;
use crate::mount::{Mount, MountError};

impl Mount {
    /// fallocate `FALLOC_FL_COLLAPSE_RANGE`: remove `[offset, offset+len)` from
    /// the file and pull every later byte down by `len`, shrinking `i_size` by
    /// `len`. Physical blocks inside the removed range are freed.
    /// # C: O(N_extents) + O(freed blocks) I/O
    pub fn collapse_range_inode(&self, ino: u32, offset: u64, len: u64) -> Result<(), MountError> {
        self.run_journaled(|m| m.collapse_range_inner(ino, offset, len))
    }

    /// fallocate `FALLOC_FL_INSERT_RANGE`: open a `len`-byte hole at `offset` by
    /// pushing every byte at or past it up by `len`, growing `i_size` by `len`.
    /// No block is allocated or freed — only logical block numbers move.
    /// # C: O(affected suffix extent nodes)
    pub fn insert_range_inode(&self, ino: u32, offset: u64, len: u64) -> Result<(), MountError> {
        self.run_journaled(|m| m.insert_range_inner(ino, offset, len))
    }

    /// Blocks-per-shift in logical units. `offset` and `len` are block-aligned
    /// by the time a shift runs, so both divisions are exact. # C: O(1)
    fn shift_units(&self, offset: u64, len: u64) -> Result<(u32, u32), MountError> {
        let bs = self.sb.block_size as u64;
        if bs == 0 { return Err(MountError::Inode(inode::InodeError::BadLen)); }
        let start = u32::try_from(offset / bs).map_err(|_| MountError::Inode(inode::InodeError::BadLen))?;
        let shift = u32::try_from(len / bs).map_err(|_| MountError::Inode(inode::InodeError::BadLen))?;
        start.checked_add(shift).ok_or(MountError::Inode(inode::InodeError::BadLen))?;
        Ok((start, shift))
    }

    fn collapse_range_inner(&self, ino: u32, offset: u64, len: u64) -> Result<(), MountError> {
        let inode = self.read_inode(ino)?;
        // Linux ext4_collapse_range is deliberately extent-only.  The
        // operation re-indexes every mapping after the removed range; an
        // indirect inode has no equivalent tree-rebuild owner here and must
        // not be passed to the extent serializer.
        if inode.i_flags & inode::EXT4_EXTENTS_FL == 0 {
            return Err(MountError::NotExtents);
        }
        let size = inode.size;
        let new_size = size.checked_sub(len).ok_or(MountError::Inode(inode::InodeError::BadLen))?;
        self.release_inode_prealloc(ino)?;
        let (start, shift) = self.shift_units(offset, len)?;
        self.mutate_extent_range(ino, super::punch::Change::Collapse { first: start, shift },
            Some(new_size), None, true).map(|_| ())
    }

    fn insert_range_inner(&self, ino: u32, offset: u64, len: u64) -> Result<(), MountError> {
        let inode = self.read_inode(ino)?;
        // Linux ext4_insert_range has the same extent-only contract as
        // collapse.  Keep the format owner singular rather than attempting
        // to reinterpret indirect pointers as extent records.
        if inode.i_flags & inode::EXT4_EXTENTS_FL == 0 {
            return Err(MountError::NotExtents);
        }
        let size = inode.size;
        let new_size = size.checked_add(len).ok_or(MountError::Inode(inode::InodeError::BadLen))?;
        let (start, shift) = self.shift_units(offset, len)?;
        self.release_inode_prealloc(ino)?;
        self.mutate_extent_range(ino, super::punch::Change::Insert { first: start, shift },
            Some(new_size), None, true).map(|_| ())
    }
}
