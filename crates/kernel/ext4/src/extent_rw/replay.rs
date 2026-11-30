//! Replace a logical range with the physical mapping named in a recovery record.

use alloc::{collections::BTreeMap, vec::Vec};
use crate::inode::{self, I_BLOCK_LEN};
use crate::{Mount, MountError};
use super::records::extent_run;

pub(crate) struct LoggedExtent {
    pub logical: u32,
    pub count: u32,
    pub mapping: Option<(u64, bool)>,
}

impl LoggedExtent {
    fn replace(&self, tree: &mut BTreeMap<u32, inode::Extent>, discarded: &mut Vec<(u64,u64)>)
        -> Result<bool, MountError> {
        let start = u64::from(self.logical);
        let end = start + u64::from(self.count);
        if self.count == 0 || end > 1 << 32 { return Err(MountError::BadBlock); }
        let mut first = self.logical;
        if let Some((_, left)) = tree.range(..=self.logical).next_back() {
            let left_end = u64::from(left.block) + u64::from(left.real_len());
            if left_end > start {
                if left_end >= end && self.mapping == Some((left.start_lba() + start - u64::from(left.block), left.is_unwritten())) {
                    return Ok(false);
                }
                first = left.block;
            }
        }
        let old: Vec<_> = tree.range(first..=(end - 1) as u32).map(|(_, run)| *run).collect();
        if old.is_empty() && self.mapping.is_none() { return Ok(false); }
        for run in old {
            tree.remove(&run.block);
            let lo = u64::from(run.block);
            let hi = lo + u64::from(run.real_len());
            let overlap = start.max(lo);
            let after = end.min(hi);
            let physical = run.start_lba();
            discarded.push((physical + overlap - lo, physical + after - lo));
            if lo < overlap {
                tree.insert(run.block, extent_run(run.block, physical, (overlap - lo) as u32, run.is_unwritten()));
            }
            if after < hi {
                tree.insert(after as u32, extent_run(after as u32, physical + after - lo, (hi - after) as u32, run.is_unwritten()));
            }
        }
        if let Some((block, unwritten)) = self.mapping {
            tree.insert(self.logical, extent_run(self.logical, block, self.count, unwritten));
        }
        Ok(true)
    }
}

impl Mount {
    pub(crate) fn replay_extent_ranges(&self, ino: u32, changes: &[LoggedExtent],
        discarded: &mut Vec<(u64,u64)>) -> Result<(), MountError> {
        let node = self.read_inode(ino)?;
        if node.i_flags & inode::EXT4_EXTENTS_FL == 0 { return Err(MountError::NotExtents); }
        let mut tree: BTreeMap<_,_> = self.collect_phys_extents(&node.i_block)?.into_iter().map(|r|
            (r.logical, extent_run(r.logical,r.phys,r.len,r.unwritten))).collect();
        let mut changed = false;
        for record in changes { changed |= record.replace(&mut tree,discarded)?; }
        if !changed { return Ok(()); }
        let mut next: Vec<_> = tree.into_values().collect();
        Self::merge_extent_records(&mut next);
        let hdr = inode::parse_extent_header(&node.i_block)?;
        let mut obsolete = Vec::new();
        self.collect_extent_meta(&node.i_block, &hdr, &mut obsolete)?;
        let (mut raw, _) = self.read_inode_bytes(ino)?;
        self.write_extent_tree(ino, &mut raw, &next)?;
        for block in obsolete { discarded.push((block, block + 1)); }
        Ok(())
    }

    pub(crate) fn restore_extent_bitmap(&self, node: &inode::Inode, retained: &mut Vec<(u64,u64)>)
        -> Result<(), MountError> {
        let hdr = inode::parse_extent_header(&node.i_block)?;
        let mut metadata = Vec::new();
        self.collect_extent_meta(&node.i_block, &hdr, &mut metadata)?;
        for block in metadata {
            self.set_assigned_blocks(block, 1, true)?;
            retained.push((block, block + 1));
        }
        for run in self.collect_phys_extents(&node.i_block)? {
            self.set_assigned_blocks(run.phys, run.len, true)?;
            retained.push((run.phys, run.phys + u64::from(run.len)));
        }
        Ok(())
    }

    pub(crate) fn restore_fc_inode(&self, ino: u32, saved: &[u8]) -> Result<(), MountError> {
        let mode = u16::from_le_bytes(saved[..2].try_into().unwrap());
        self.claim_replayed_inode(ino, mode & inode::S_IFMT == inode::S_IFDIR)?;
        let (mut raw, _) = self.read_inode_bytes(ino)?;
        let fields = 0x28 + I_BLOCK_LEN;
        raw[..0x28].copy_from_slice(&saved[..0x28]);
        raw[fields..saved.len()].copy_from_slice(&saved[fields..]);
        let flags = u32::from_le_bytes(raw[0x20..0x24].try_into().unwrap());
        if flags & inode::EXT4_EXTENTS_FL != 0 {
            let root: &mut [u8; I_BLOCK_LEN] = (&mut raw[0x28..fields]).try_into().unwrap();
            if u16::from_le_bytes([root[0], root[1]]) != inode::EXT4_EXT_MAGIC {
                root.fill(0);
                inode::write_extent_header(root, &inode::ExtentHeader {
                    magic: inode::EXT4_EXT_MAGIC, entries: 0, max: 4, depth: 0, generation: 0,
                });
            }
            let sectors = self.count_all_sectors(root)?
                .checked_add(super::external_xattr_sectors(&self.sb, &raw)).ok_or(MountError::BadBlock)?;
            let units = if flags & inode::EXT4_HUGE_FILE_FL != 0 { sectors / self.sb.sectors_per_block() } else { sectors };
            raw[0x1c..0x20].copy_from_slice(&units.to_le_bytes());
            raw[0x74..0x76].fill(0);
        } else if flags & inode::EXT4_INLINE_DATA_FL != 0 {
            raw[0x28..fields].copy_from_slice(&saved[0x28..fields]);
        }
        self.write_inode_bytes(ino, &raw)
    }
}

#[cfg(test)]
#[path = "replay/tests/ranges.rs"]
mod ranges;
