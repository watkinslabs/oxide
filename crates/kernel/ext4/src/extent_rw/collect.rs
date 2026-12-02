use crate::inode::{self, I_BLOCK_LEN};
use crate::mount::{Mount, MountError};
use alloc::vec::Vec;


impl Mount {
    /// Return ordered leaf geometry after checking each child depth decreases.
    /// # C: O(N_extents) + O(tree blocks) I/O
    pub(crate) fn collect_phys_extents(&self, i_block: &[u8; I_BLOCK_LEN])
        -> Result<Vec<PhysRun>, MountError>
    {
        let hdr = inode::parse_extent_header(i_block)?;
        if hdr.depth > inode::EXT4_MAX_EXTENT_DEPTH { return Err(MountError::CorruptExtentTree); }
        let mut out: Vec<PhysRun> = Vec::new();
        if hdr.depth == 0 {
            for i in 0..hdr.entries {
                if let Some(e) = inode::parse_inline_extent(i_block, &hdr, i) { out.push(PhysRun::of(&e)); }
            }
        } else {
            for i in 0..hdr.entries {
                if let Some(idx) = inode::parse_extent_idx(i_block, &hdr, i) {
                    self.collect_subtree_phys(idx.leaf_lba(), hdr.depth, &mut out)?;
                }
            }
        }
        out.sort_unstable_by_key(|r| r.logical);
        Ok(out)
    }

    /// Collect mapped blocks from either an extent inode or a legacy indirect
    /// inode. Legacy runs are also used by mutation callers to distinguish
    /// mapped blocks from holes; pointer-tree publication remains owned by
    /// the indirect mapper. # C: O(file blocks × indirect depth)
    pub(crate) fn collect_inode_phys_extents(&self, inode: &inode::Inode)
        -> Result<Vec<PhysRun>, MountError>
    {
        if inode.i_flags & inode::EXT4_EXTENTS_FL != 0 {
            return self.collect_phys_extents(&inode.i_block);
        }
        if inode.i_flags & inode::EXT4_INLINE_DATA_FL != 0 {
            return Err(MountError::NotExtents);
        }
        let bs = u64::from(self.sb.block_size);
        let blocks = inode.size.saturating_add(bs - 1) / bs;
        let mut out: Vec<PhysRun> = Vec::new();
        for logical in 0..blocks {
            let logical = u32::try_from(logical).map_err(|_| MountError::BadBlock)?;
            let phys = match if inode.ino == self.sb.journal_inum {
                self.resolve_indirect_pblock_for_journal(inode, logical)
            } else {
                self.resolve_pblock(inode, logical)
            } {
                Ok(phys) => phys,
                Err(MountError::NotFound) => continue,
                Err(error) => return Err(error),
            };
            if let Some(last) = out.last_mut() {
                if last.logical.saturating_add(last.len) == logical
                    && last.phys.saturating_add(u64::from(last.len)) == phys
                {
                    last.len = last.len.saturating_add(1);
                    continue;
                }
            }
            out.push(PhysRun { logical, phys, len: 1, unwritten: false });
        }
        Ok(out)
    }

    /// Public physical extent map of an inode: `(logical_block, physical_block,
    /// len_blocks, unwritten)` runs ascending by logical block — the geometry
    /// `FS_IOC_FIEMAP` reports (the VFS `fiemap` override scales these to bytes).
    /// Reads the inode, then walks its leaf extents. # C: O(N_extents) + I/O
    pub fn extent_map(&self, ino: u32) -> Result<Vec<(u32, u64, u32, bool)>, MountError> {
        let i = self.read_inode(ino)?;
        Ok(self.collect_inode_phys_extents(&i)?
            .into_iter().map(|r| (r.logical, r.phys, r.len, r.unwritten)).collect())
    }

    /// Collect an external extent subtree. # C: O(subtree blocks) I/O
    fn collect_subtree_phys(&self, lba: u64, parent_depth: u16, out: &mut Vec<PhysRun>)
        -> Result<(), MountError>
    {
        let buf = self.read_metadata_block(lba)?;
        let hdr = inode::parse_extent_header_slice(&buf)?;
        if !inode::extent_child_depth_ok(parent_depth, hdr.depth) {
            return Err(MountError::CorruptExtentTree);
        }
        if hdr.depth == 0 {
            for i in 0..hdr.entries {
                if let Some(e) = inode::parse_inline_extent_slice(&buf, &hdr, i) { out.push(PhysRun::of(&e)); }
            }
        } else {
            for i in 0..hdr.entries {
                if let Some(idx) = inode::parse_extent_idx_slice(&buf, &hdr, i) {
                    self.collect_subtree_phys(idx.leaf_lba(), hdr.depth, out)?;
                }
            }
        }
        Ok(())
    }


}

/// One physical leaf-extent run for FIEMAP: logical block, physical block,
/// length in blocks, and whether it is an unwritten (fallocate-preallocated)
/// extent. Block units — the caller scales by block size to bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct PhysRun {
    pub logical:   u32,
    pub phys:      u64,
    pub len:       u32,
    pub unwritten: bool,
}

impl PhysRun {
    /// # C: O(1)
    pub(in crate::extent_rw) fn of(e: &inode::Extent) -> Self {
        Self { logical: e.block, phys: e.start_lba(), len: e.real_len(), unwritten: e.is_unwritten() }
    }
}
