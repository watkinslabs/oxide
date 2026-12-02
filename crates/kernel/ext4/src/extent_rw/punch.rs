// fallocate PUNCH_HOLE — deallocate a byte range, turning it into holes.
// Whole blocks fully inside the range are freed and removed from the extent
// tree; partial-block edges are zeroed in place (Linux `ext4_punch_hole`).
// Only intersecting paths are prepared; mapping and bitmap retirement publish together.

mod cursor;
mod clusters;
mod plan;
mod publish;
mod move_ext;
mod tree;

mod window;
pub(in crate::extent_rw) use plan::Change;

use crate::inode::{self, I_BLOCK_LEN};
use crate::mount::{Mount, MountError};
use alloc::vec::Vec;

/// A request reaching EOF removes the containing allocation block, while
/// KEEP_SIZE preserves the byte EOF. Requests wholly past EOF do no work.
/// # C: O(1)
pub(crate) fn punch_end(size: u64, offset: u64, len: u64, block_size: u64)
    -> Result<Option<u64>, MountError>
{
    if len == 0 || offset >= size { return Ok(None); }
    let end = offset.checked_add(len).ok_or(MountError::Inode(inode::InodeError::BadLen))?;
    let end = if end >= size { size.div_ceil(block_size).checked_mul(block_size)
        .ok_or(MountError::Inode(inode::InodeError::BadLen))? } else { end };
    Ok(Some(end))
}

impl Mount {
    /// fallocate `FALLOC_FL_PUNCH_HOLE` (always with KEEP_SIZE): deallocate
    /// `[offset, offset+len)`, leaving holes that read as zeros. File size is
    /// unchanged. # C: O(N_extents) + O(freed blocks) I/O
    pub fn punch_hole_inode(&self, ino: u32, offset: u64, len: u64) -> Result<(), MountError> {
        self.punch_hole_progress(ino, offset, len, true, &mut super::ZeroedBytes::default())
    }

    /// # C: O(visited mapping windows + retirement I/O)
    pub(crate) fn punch_hole_progress(&self, ino: u32, offset: u64, len: u64,
        backing_edges: bool, done: &mut super::ZeroedBytes)
        -> Result<(), MountError> {
        if len == 0 { return Ok(()); }
        let bs = self.sb.block_size as u64;
        let mut inode = self.read_inode(ino)?;
        // Linux converts inline data before punch-hole. Falling through to
        // the legacy owner would interpret payload bytes as block pointers.
        if inode.i_flags & inode::EXT4_INLINE_DATA_FL != 0 {
            self.convert_range_inline(&inode, None)?;
            inode = self.read_inode(ino)?;
        }
        let Some(end) = punch_end(inode.size, offset, len, bs)? else { return Ok(()); };

        // Linux ext4_punch_hole discards inode-local preallocation before it
        // changes the extent layout.  Otherwise a retained tail can remain
        // masked in the allocator after the punched range has been rebuilt.
        self.release_inode_prealloc(ino)?;

        // Zero the partial-block edges in place (keeps the edge blocks allocated;
        // only WHOLE blocks fully inside the range are deallocated).
        let first_full = offset.div_ceil(bs);
        let last_full_excl = end / bs;
        let left_end = core::cmp::min(end, first_full * bs);
        if backing_edges { self.zero_block_part(&inode, offset, left_end - offset)?; }
        done.head = offset..left_end;
        let right_start = left_end.max(last_full_excl * bs);
        if backing_edges { self.zero_block_part(&inode, right_start, end - right_start)?; }

        done.tail = right_start..end;
        if first_full < last_full_excl {
            let mut retired_from = None;
            let result = self.retire_extent_windows(ino, first_full..last_full_excl, None, None, true,
                &mut None, &mut retired_from);
            if let Some(first) = retired_from { done.blocks = first * bs..last_full_excl * bs; }
            result?;
        }
        Ok(())
    }

    /// Remove whole logical blocks without rebuilding untouched extent paths.
    /// # C: O(affected extent nodes + freed blocks)
    pub(super) fn remove_extent_blocks(&self, ino: u32, first: u32, last: u32) -> Result<(u64, u64), MountError> {
        self.mutate_extent_range(ino, Change::Punch { first: u64::from(first), end: u64::from(last) + 1 },
            None, None, true)
    }

    /// Collect ONLY the extent-tree metadata node blocks (interior + leaf), not
    /// data blocks. No-op for a depth-0 inline tree. # C: O(tree) block reads
    pub(super) fn collect_extent_meta(&self, ino: u32, generation: u32, i_block: &[u8; I_BLOCK_LEN],
        hdr: &inode::ExtentHeader, out: &mut Vec<u64>) -> Result<(), MountError>
    {
        self.extent_storage_blocks(ino, generation, i_block, *hdr,
            &mut |block| out.push(block), &mut |_| {}).map(|_| ())
    }

    /// Complete geometry is needed during replay inode reconstruction, not
    /// ordinary range mutations. Share its checked walk with metadata collection.
    /// # C: O(extent tree nodes + records)
    pub(super) fn extent_tree_sectors(&self, ino: u32, generation: u32, root: &[u8; I_BLOCK_LEN]) -> Result<u64, MountError> {
        let hdr = inode::parse_extent_header(root)?;
        let mut extents = Vec::new();
        let mut metadata = 0u64;
        self.extent_storage_blocks(ino, generation, root, hdr,
            &mut |_| metadata += 1, &mut |extent| extents.push(extent))?;
        let data = clusters::extent_cluster_count(&self.sb, &extents)?;
        data.checked_add(metadata).and_then(|clusters|
            clusters.checked_mul(self.sb.sectors_per_cluster())).ok_or(MountError::BadBlock)
    }

    fn extent_storage_blocks(&self, ino: u32, generation: u32, bytes: &[u8],
        hdr: inode::ExtentHeader, metadata: &mut impl FnMut(u64),
        data: &mut impl FnMut(inode::Extent)) -> Result<u64, MountError>
    {
        if hdr.depth > inode::EXT4_MAX_EXTENT_DEPTH { return Err(MountError::CorruptExtentTree); }
        if hdr.depth == 0 {
            let extents = (0..hdr.entries).map(|index|
                inode::parse_inline_extent_slice(bytes, &hdr, index).ok_or(MountError::CorruptExtentTree))
                .collect::<Result<Vec<_>, _>>()?;
            let blocks = tree::validate_extent_records(self, extents.iter().copied().map(Ok))?;
            for extent in extents { data(extent); }
            return Ok(blocks);
        }
        let mut blocks = 0u64;
        for index in 0..hdr.entries {
            let child = inode::parse_extent_idx_slice(bytes, &hdr, index).ok_or(MountError::CorruptExtentTree)?.leaf_lba();
            let bytes = tree::read_extent_node(self, ino, generation, child, hdr.depth - 1)?;
            let header = inode::parse_extent_header_slice(&bytes)?;
            let count = self.extent_storage_blocks(ino, generation, &bytes, header, metadata, data)?;
            blocks = blocks.checked_add(1).and_then(|blocks| blocks.checked_add(count)).ok_or(MountError::BadBlock)?;
            metadata(child);
        }
        Ok(blocks)
    }
}
