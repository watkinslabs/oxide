// fallocate PUNCH_HOLE — deallocate a byte range, turning it into holes.
// Whole blocks fully inside the range are freed and removed from the extent
// tree; partial-block edges are zeroed in place (Linux `ext4_punch_hole`).
// The extent tree is rebuilt from the surviving runs (general across depth 0/1).

use crate::inode::{self, Extent, I_BLOCK_LEN};
use crate::mount::{Mount, MountError};
use crate::balloc::reserve::ReserveFlags;
use alloc::vec::Vec;

use super::records::extent_run as mk_extent;

impl Mount {
    /// fallocate `FALLOC_FL_PUNCH_HOLE` (always with KEEP_SIZE): deallocate
    /// `[offset, offset+len)`, leaving holes that read as zeros. File size is
    /// unchanged. # C: O(N_extents) + O(freed blocks) I/O
    pub fn punch_hole_inode(&self, ino: u32, offset: u64, len: u64) -> Result<(), MountError> {
        self.run_journaled(|m| m.punch_hole_inner(ino, offset, len))
    }

    fn punch_hole_inner(&self, ino: u32, offset: u64, len: u64) -> Result<(), MountError> {
        if len == 0 { return Ok(()); }
        let bs = self.sb.block_size as u64;
        let mut inode = self.read_inode(ino)?;
        // Linux converts inline data before punch-hole. Falling through to
        // the legacy owner would interpret payload bytes as block pointers.
        if inode.i_flags & inode::EXT4_INLINE_DATA_FL != 0 {
            self.convert_inline_data(ino, &inode, 0, &[])?;
            inode = self.read_inode(ino)?;
        }
        if inode.i_flags & inode::EXT4_EXTENTS_FL == 0 {
            return self.punch_legacy_inode_inner(ino, offset, len);
        }
        let size = inode.size;
        let end = core::cmp::min(
            offset.checked_add(len).ok_or(MountError::Inode(inode::InodeError::BadLen))?,
            size,
        );
        if offset >= end { return Ok(()); }

        // Linux ext4_punch_hole discards inode-local preallocation before it
        // changes the extent layout.  Otherwise a retained tail can remain
        // masked in the allocator after the punched range has been rebuilt.
        self.release_inode_prealloc(ino)?;

        // Zero the partial-block edges in place (keeps the edge blocks allocated;
        // only WHOLE blocks fully inside the range are deallocated).
        let first_full = offset.div_ceil(bs);
        let last_full_excl = end / bs;
        let left_end = core::cmp::min(end, first_full * bs);
        self.zero_block_part(&inode, offset, left_end - offset)?;
        let right_start = left_end.max(last_full_excl * bs);
        self.zero_block_part(&inode, right_start, end - right_start)?;

        if first_full < last_full_excl {
            self.punch_blocks_rebuild(ino, first_full as u32, (last_full_excl - 1) as u32)?;
        }
        Ok(())
    }

    /// Remove whole logical blocks `[first, last]` from the extent tree: collect
    /// every data run, free the OLD extent-tree metadata nodes, subtract the
    /// punched range (freeing the physical blocks + splitting straddling
    /// extents), then rebuild the tree from the survivors.
    /// # C: O(extents + freed blocks)
    pub(super) fn punch_blocks_rebuild(&self, ino: u32, first: u32, last: u32) -> Result<(u32, u32), MountError> {
        let (mut ibytes, _off) = self.read_inode_bytes(ino)?;
        let mut i_block = [0u8; I_BLOCK_LEN];
        i_block.copy_from_slice(&ibytes[0x28..0x28 + I_BLOCK_LEN]);
        let hdr = inode::parse_extent_header(&i_block)?;

        let runs = self.collect_phys_extents(&i_block)?;
        let mut meta_to_free = Vec::new();
        self.collect_extent_meta(&i_block, &hdr, &mut meta_to_free)?;

        let (ps, pe) = (u64::from(first), u64::from(last) + 1);
        let mut out: Vec<Extent> = Vec::new();
        let mut data_to_free = Vec::new();
        for r in runs {
            let es = u64::from(r.logical);
            let ee = es + u64::from(r.len);
            let is = es.max(ps);
            let ie = ee.min(pe);
            if is >= ie {
                out.push(mk_extent(r.logical, r.phys, r.len, r.unwritten));
                continue;
            }
            for b in is..ie { data_to_free.push(r.phys + (b - es)); }
            if is > es { out.push(mk_extent(r.logical, r.phys, (is - es) as u32, r.unwritten)); }
            if ie < ee { out.push(mk_extent(ie as u32, r.phys + (ie - es), (ee - ie) as u32, r.unwritten)); }
        }
        out.sort_unstable_by_key(|e| e.block);
        let (old_sectors, sectors) = self.write_extent_tree(ino, &mut ibytes, &out)?;
        for b in data_to_free.into_iter().chain(meta_to_free.into_iter()) {
            if let Err(e) = self.free_block(b) {
                return Err(self.rollback_i_blocks_delta(ino, sectors, old_sectors, e));
            }
        }
        Ok((old_sectors, sectors))
    }

    /// Collect ONLY the extent-tree metadata node blocks (interior + leaf), not
    /// data blocks. No-op for a depth-0 inline tree. # C: O(tree) block reads
    pub(super) fn collect_extent_meta(&self, i_block: &[u8; I_BLOCK_LEN], hdr: &inode::ExtentHeader, out: &mut Vec<u64>) -> Result<(), MountError> {
        if hdr.depth == 0 { return Ok(()); }
        for i in 0..hdr.entries {
            if let Some(idx) = inode::parse_extent_idx(i_block, hdr, i) {
                self.collect_meta_subtree(idx.leaf_lba(), hdr.depth - 1, out)?;
            }
        }
        Ok(())
    }

    fn collect_meta_subtree(&self, lba: u64, depth: u16, out: &mut Vec<u64>) -> Result<(), MountError> {
        if depth > 0 {
            let buf = self.read_metadata_block(lba)?;
            let chdr = inode::parse_extent_header_slice(&buf)?;
            for i in 0..chdr.entries {
                if let Some(idx) = inode::parse_extent_idx_slice(&buf, &chdr, i) {
                    self.collect_meta_subtree(idx.leaf_lba(), depth - 1, out)?;
                }
            }
        }
        out.push(lba);
        Ok(())
    }

    /// Publish a balanced extent tree and its sector count together. The old
    /// tree remains reachable until the new root has been staged successfully.
    pub(super) fn write_extent_tree(&self, ino: u32, ibytes: &mut Vec<u8>, extents: &[Extent]) -> Result<(u32, u32), MountError> {
        let mut allocated = Vec::new();
        let result = (|| {
            let root = self.rebuild_root(ino, Self::inode_generation(ibytes), extents, &mut allocated)?;
            let sectors = self.count_all_sectors(&root)?.saturating_add(super::external_xattr_sectors(&self.sb, ibytes));
            let old = u32::from_le_bytes(ibytes[0x1c..0x20].try_into().unwrap());
            self.account_i_blocks_delta(ino, old, sectors)?;
            ibytes[0x1c..0x20].copy_from_slice(&sectors.to_le_bytes());
            ibytes[0x28..0x28 + I_BLOCK_LEN].copy_from_slice(&root);
            self.write_inode_bytes_data(ino, ibytes).map_err(|e| self.rollback_i_blocks_delta(ino, sectors, old, e))?;
            Ok((old,sectors))
        })();
        if result.is_err() { self.free_allocated_blocks(&allocated); }
        result
    }

    fn rebuild_root(&self, ino: u32, generation: u32, extents: &[Extent], allocated: &mut Vec<u64>)
        -> Result<[u8; I_BLOCK_LEN], MountError> {
        let mut root = [0; I_BLOCK_LEN];
        let mut header = inode::ExtentHeader { magic: inode::EXT4_EXT_MAGIC, entries: 0, max: 4, depth: 0, generation: 0 };
        if extents.len() <= usize::from(header.max) {
            Self::write_inline_extents(&mut root, header, extents);
            return Ok(root);
        }
        let bs = self.sb.block_size as usize;
        let capacity = crate::csum::extent_block_max(&self.sb, bs);
        let hint = self.extent_hint_group(extents, extents[0].block);
        let mut indexes = Vec::new();
        let mut write = |logical, bytes: &mut Vec<u8>| -> Result<inode::ExtentIdx, MountError> {
            let block = self.alloc_block_flags(hint, ReserveFlags::METADATA_NOFAIL)?;
            allocated.push(block);
            self.write_extent_block(ino, generation, block, bytes)?;
            Ok(Self::idx_for_lba(logical,block))
        };
        let mut buf = alloc::vec![0; bs];
        header.max = capacity;
        for chunk in extents.chunks(usize::from(capacity)) {
            Self::write_slice_extents(&mut buf, header, chunk);
            indexes.push(write(chunk[0].block, &mut buf)?);
        }
        header.depth = 1;
        while indexes.len() > 4 {
            if header.depth >= inode::EXT4_MAX_EXTENT_DEPTH { return Err(MountError::ExtentTreeFull); }
            let mut next = Vec::with_capacity(indexes.len().div_ceil(usize::from(capacity)));
            for chunk in indexes.chunks(usize::from(capacity)) {
                    Self::write_slice_indices(&mut buf, header, chunk);
                next.push(write(chunk[0].block, &mut buf)?);
            }
            indexes = next;
            header.depth += 1;
        }
        header.max = 4;
        Self::write_inline_indices(&mut root, header, &indexes);
        Ok(root)
    }
}
