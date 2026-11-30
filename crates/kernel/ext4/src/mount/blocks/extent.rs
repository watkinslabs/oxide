use alloc::vec::Vec;
use crate::inode::{self, Inode};
use crate::{Mount, MountError};

impl Mount {
    /// Like `resolve_pblock` but also returns how many CONTIGUOUS file blocks
    /// (physically contiguous, within the mapping extent) start at `file_blk` —
    /// the span the readahead reader can fetch in ONE device op. # C: O(depth)
    pub(crate) fn resolve_pblock_run(&self, inode: &Inode, file_blk: u32)
        -> Result<(u64, u32), MountError>
    {
        self.lookup_block_run(inode, file_blk, false)
    }

    pub(crate) fn lookup_block_run(&self, inode: &Inode, file_blk: u32, include_unwritten: bool)
        -> Result<(u64, u32), MountError>
    {
        if inode.i_flags & inode::EXT4_EXTENTS_FL == 0 {
            return self.resolve_indirect_pblock(inode, file_blk).map(|p| (p, 1));
        }
        let i_block = &inode.i_block;
        let hdr = inode::parse_extent_header(i_block)?;
        if hdr.depth == 0 { return self.leaf_pblock_run_inline(i_block, &hdr, file_blk, include_unwritten); }
        let (_, buf, leaf) = self.external_leaf(inode, hdr, file_blk)?;
        self.leaf_pblock_run_slice(&buf, &leaf, file_blk, include_unwritten)
    }

    pub(crate) fn external_leaf(&self, inode: &Inode, hdr: inode::ExtentHeader, file_blk: u32)
        -> Result<(u64, alloc::sync::Arc<Vec<u8>>, inode::ExtentHeader), MountError>
    {
        if hdr.depth > inode::EXT4_MAX_EXTENT_DEPTH { return Err(MountError::CorruptExtentTree); }
        let mut expected_depth = hdr.depth;
        let mut child_lba = self.find_child_for(&inode.i_block, &hdr, file_blk)?;
        loop {
            let buf = self.read_metadata_block_shared(child_lba)?;
            if inode.ino != 0
                && !crate::csum::verify_extent_block_csum(&self.sb, inode.ino, inode.generation, &buf)
            {
                crate::mount::first_csum_failure(b"extent", inode.ino as u64, child_lba);
                return Err(MountError::BadChecksum);
            }
            let chdr = inode::parse_extent_header_slice(&buf)?;
            if !inode::extent_child_depth_ok(expected_depth, chdr.depth) {
                return Err(MountError::CorruptExtentTree);
            }
            expected_depth = chdr.depth;
            if chdr.depth == 0 { return Ok((child_lba, buf, chdr)); }
            child_lba = self.find_child_for_slice(&buf, &chdr, file_blk)?;
        }
    }

    fn leaf_pblock_run_inline(&self, i_block: &[u8; inode::I_BLOCK_LEN],
                              hdr: &inode::ExtentHeader, file_blk: u32, include_unwritten: bool) -> Result<(u64, u32), MountError> {
        for i in 0..hdr.entries {
            let e = inode::parse_inline_extent(i_block, hdr, i).ok_or(MountError::BlockIo)?;
            if file_blk >= e.block && file_blk - e.block < e.real_len() {
                if e.is_unwritten() && !include_unwritten { return Err(MountError::NotFound); }
                let off = file_blk - e.block;
                let phys = e.start_lba() + off as u64;
                let run = e.real_len() - off;
                self.check_inode_blocks(phys, run as u64)?;
                return Ok((phys, run));
            }
        }
        Err(MountError::NotFound)
    }

    fn leaf_pblock_run_slice(&self, buf: &[u8], hdr: &inode::ExtentHeader, file_blk: u32, include_unwritten: bool)
        -> Result<(u64, u32), MountError>
    {
        for i in 0..hdr.entries {
            let e = inode::parse_inline_extent_slice(buf, hdr, i).ok_or(MountError::BlockIo)?;
            if file_blk >= e.block && file_blk - e.block < e.real_len() {
                if e.is_unwritten() && !include_unwritten { return Err(MountError::NotFound); }
                let off = file_blk - e.block;
                let phys = e.start_lba() + off as u64;
                let run = e.real_len() - off;
                self.check_inode_blocks(phys, run as u64)?;
                return Ok((phys, run));
            }
        }
        Err(MountError::NotFound)
    }

    /// Map a file-logical block → physical LBA by descending the extent
    /// tree from the inode `i_block` through ANY number of interior levels
    /// (depth 0..=5 per the ext4 spec — Linux `ext4_ext_binsearch`/
    /// `ext4_find_extent`). Replaces the old depth-0/1/2 hand-unroll that
    /// returned `DepthUnsupported` past depth 2.
    /// # C: O(depth) block I/Os + O(entries) per level
    pub(crate) fn resolve_pblock(&self, inode: &Inode, file_blk: u32)
        -> Result<u64, MountError>
    {
        if inode.i_flags & inode::EXT4_EXTENTS_FL == 0 {
            return self.resolve_indirect_pblock(inode, file_blk);
        }
        let i_block = &inode.i_block;
        let hdr = inode::parse_extent_header(i_block)?;
        if hdr.depth == 0 {
            return self.leaf_pblock_inline(i_block, &hdr, file_blk);
        }
        if hdr.depth > inode::EXT4_MAX_EXTENT_DEPTH { return Err(MountError::CorruptExtentTree); }
        // ext4 keeps every leaf at the same level, so each interior node's
        // child is exactly one level shallower. Track the expected depth and
        // require it to strictly decrease — a node that doesn't is a corrupt
        // (potentially cyclic) tree, and descending it would loop forever doing
        // block I/O (DoS / uninterruptible D-state). Bounds the walk to
        // `hdr.depth` (≤ EXT4_MAX_EXTENT_DEPTH) iterations.
        let mut expected_depth = hdr.depth;
        let mut child_lba = self.find_child_for(i_block, &hdr, file_blk)?;
        loop {
            // Read interior nodes through the running_buffers-coherent metadata path, not
            // raw `read_byte_range`: an in-flight journal scope keeps freshly
            // written extent blocks in `state.running_buffers` before they hit disk, so a
            // raw read mid-transaction would see stale bytes.
            let buf = self.read_metadata_block_shared(child_lba)?;
            // External extent block carries an owned metadata_csum tail; verify
            // it against the per-inode seed (skip when ino unset, e.g. journal
            // inode built before stamping). No-op without the metadata_csum feat.
            if inode.ino != 0
                && !crate::csum::verify_extent_block_csum(&self.sb, inode.ino, inode.generation, &buf)
            {
                crate::mount::first_csum_failure(b"extent", inode.ino as u64, child_lba);
                return Err(MountError::BadChecksum);
            }
            let chdr = inode::parse_extent_header_slice(&buf)?;
            if !inode::extent_child_depth_ok(expected_depth, chdr.depth) {
                return Err(MountError::CorruptExtentTree);
            }
            expected_depth = chdr.depth;
            if chdr.depth == 0 {
                return self.leaf_pblock_slice(&buf, &chdr, file_blk);
            }
            child_lba = self.find_child_for_slice(&buf, &chdr, file_blk)?;
        }
    }

    /// Leaf (depth-0) lookup against the inline i_block → physical LBA.
    fn leaf_pblock_inline(&self, i_block: &[u8; inode::I_BLOCK_LEN],
                          hdr: &inode::ExtentHeader, file_blk: u32) -> Result<u64, MountError> {
        for i in 0..hdr.entries {
            let e = inode::parse_inline_extent(i_block, hdr, i).ok_or(MountError::BlockIo)?;
            if file_blk >= e.block && file_blk - e.block < e.real_len() {
                if e.is_unwritten() { return Err(MountError::NotFound); }
                let phys = e.start_lba() + (file_blk - e.block) as u64;
                self.check_inode_blocks(phys, 1)?;
                return Ok(phys);
            }
        }
        Err(MountError::NotFound)
    }

    /// Leaf (depth-0) lookup against a child block slice → physical LBA.
    fn leaf_pblock_slice(&self, buf: &[u8], hdr: &inode::ExtentHeader, file_blk: u32)
        -> Result<u64, MountError>
    {
        for i in 0..hdr.entries {
            let e = inode::parse_inline_extent_slice(buf, hdr, i).ok_or(MountError::BlockIo)?;
            if file_blk >= e.block && file_blk - e.block < e.real_len() {
                if e.is_unwritten() { return Err(MountError::NotFound); }
                let phys = e.start_lba() + (file_blk - e.block) as u64;
                self.check_inode_blocks(phys, 1)?;
                return Ok(phys);
            }
        }
        Err(MountError::NotFound)
    }

    /// Inline-i_block idx walk (depth>0).
    fn find_child_for(&self, i_block: &[u8; inode::I_BLOCK_LEN],
                      hdr: &inode::ExtentHeader, file_blk: u32)
        -> Result<u64, MountError>
    {
        let mut best: Option<inode::ExtentIdx> = None;
        for i in 0..hdr.entries {
            let idx = inode::parse_extent_idx(i_block, hdr, i)
                .ok_or(MountError::NotFound)?;
            if idx.block <= file_blk {
                match best {
                    Some(b) if b.block >= idx.block => {}
                    _ => best = Some(idx),
                }
            }
        }
        best.map(|b| b.leaf_lba()).ok_or(MountError::NotFound)
    }

    fn find_child_for_slice(&self, buf: &[u8], hdr: &inode::ExtentHeader, file_blk: u32)
        -> Result<u64, MountError>
    {
        let mut best: Option<inode::ExtentIdx> = None;
        for i in 0..hdr.entries {
            let idx = inode::parse_extent_idx_slice(buf, hdr, i)
                .ok_or(MountError::NotFound)?;
            if idx.block <= file_blk {
                match best {
                    Some(b) if b.block >= idx.block => {}
                    _ => best = Some(idx),
                }
            }
        }
        best.map(|b| b.leaf_lba()).ok_or(MountError::NotFound)
    }
}
