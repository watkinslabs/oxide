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
        self.shift_range(ino, offset, len, false)
    }

    /// fallocate `FALLOC_FL_INSERT_RANGE`: open a `len`-byte hole at `offset` by
    /// pushing every byte at or past it up by `len`, growing `i_size` by `len`.
    /// No block is allocated or freed — only logical block numbers move.
    /// # C: O(affected suffix extent nodes)
    pub fn insert_range_inode(&self, ino: u32, offset: u64, len: u64) -> Result<(), MountError> {
        self.shift_range(ino, offset, len, true)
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

    fn shift_range(&self, ino: u32, offset: u64, len: u64, right: bool) -> Result<(), MountError> {
        let raw = self.read_inode(ino)?;
        if raw.i_flags & inode::EXT4_EXTENTS_FL == 0 { return Err(MountError::NotExtents); }
        let bad = MountError::Inode(inode::InodeError::BadLen);
        let alignment = u64::from(self.sb.cluster_size);
        if alignment == 0 || len == 0 || (offset | len) % alignment != 0 || offset >= raw.size {
            return Err(bad);
        }
        let (first, shift) = self.shift_units(offset, len)?;
        let mut remaining = u64::from(first)..1u64 << 32;
        let delta = if right { i64::from(shift) } else { -i64::from(shift) };
        let size = if right { raw.size.checked_add(len) } else { raw.size.checked_sub(len) }.ok_or(bad)?;
        self.release_inode_prealloc(ino)?;
        if right {
            // Verify the highest moved key, including KEEP_SIZE extents past EOF.
            if let Some(last) = self.extent_leaf_window(&raw, remaining.clone(), true)? {
                if last.end + u64::from(shift) > u64::from(u32::MAX) { return Err(bad); }
            }
            self.set_inode_size(ino, size)?;
        } else {
            if offset >= size { return Err(bad); }
            let after = u64::from(first) + u64::from(shift);
            self.retire_extent_windows(ino, u64::from(first)..after, None, None, true, &mut None, &mut None)?;
            remaining.start = after;
        }
        while !remaining.is_empty() {
            let raw = self.read_inode(ino)?;
            let Some(edit) = self.next_leaf_edit(&raw, remaining.clone(), delta)? else { break; };
            let scope = self.begin_journal(edit.credits)?;
            scope.finish(self.mutate_extent_range(ino, super::punch::Change::Shift {
                first: edit.keys.start, end: edit.keys.end, delta,
            }, None, None, true))?;
            if right { remaining.end = edit.keys.start; } else { remaining.start = edit.keys.end; }
        }
        if !right { self.set_inode_size(ino, size)?; }
        Ok(())
    }
}
