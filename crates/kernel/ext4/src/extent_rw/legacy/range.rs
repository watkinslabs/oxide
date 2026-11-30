//! One present-pointer range planner for legacy truncate and hole punching.
use alloc::{collections::BTreeSet, vec::Vec};
use core::ops::Range;
use crate::{inode, Inode, Mount, MountError};
use super::DIRECT_BLOCKS;

#[derive(Default)]
struct LegacyRemoval {
    freed: Vec<u64>,
    tables: Vec<(u64, Vec<u8>)>,
    visited: BTreeSet<u64>,
}

impl Mount {
    /// Remove full blocks while retaining partial edge mappings and i_size.
    /// # C: O(present pointer tables intersecting the range + blocks freed)
    pub(crate) fn punch_legacy_inode_inner(&self, ino: u32, offset: u64, len: u64) -> Result<(), MountError> {
        if len == 0 { return Ok(()); }
        let bs = u64::from(self.sb.block_size);
        let inode = self.read_inode(ino)?;
        let Some(end) = super::super::punch::punch_end(inode.size, offset, len, bs)? else { return Ok(()); };
        self.release_inode_prealloc(ino)?;
        let first = offset.div_ceil(bs);
        let last = end / bs;
        let left_end = end.min(first.saturating_mul(bs));
        self.zero_block_part(&inode, offset, left_end - offset)?;
        let right_start = left_end.max(last * bs);
        self.zero_block_part(&inode, right_start, end - right_start)?;
        if first >= last { return Ok(()); }
        self.remove_legacy_range(&inode, first..last, inode.size, None, true).map(|_| ())
    }

    /// Truncate and punch share pointer removal and physical/quota publication.
    /// # C: O(present pointer tables intersecting the suffix + blocks freed)
    pub(crate) fn truncate_legacy_inode_inner(&self, inode: &Inode, old_size: u64, new_len: u64,
        meta: Option<super::super::meta::InodeMetaUpdate>, account_quota: bool) -> Result<u64, MountError>
    {
        let bs = u64::from(self.sb.block_size);
        if new_len > old_size {
            if old_size % bs != 0 {
                self.zero_block_part(inode, old_size, (new_len - old_size).min(bs - old_size % bs))?;
            }
            return self.set_inode_size_with_meta_count(inode.ino, new_len, meta);
        }
        if new_len % bs != 0 { self.zero_block_part(inode, new_len, bs - new_len % bs)?; }
        self.release_inode_prealloc(inode.ino)?;
        self.remove_legacy_range(inode, new_len.div_ceil(bs)..u64::MAX, new_len, meta, account_quota)
    }

    fn remove_legacy_range(&self, inode: &Inode, range: Range<u64>, size: u64,
        meta: Option<super::super::meta::InodeMetaUpdate>, account_quota: bool) -> Result<u64, MountError>
    {
        let ino = inode.ino;
        let bs = u64::from(self.sb.block_size);
        let (mut raw, offset) = self.read_inode_bytes(ino)?;
        let plan = self.plan_legacy_removal(&mut raw, range)?;
        let freed = u64::try_from(plan.freed.len()).map_err(|_| MountError::BadBlock)?
            .checked_mul(u64::from(self.sb.sectors_per_block())).ok_or(MountError::BadBlock)?;
        let old_sectors = inode.i_blocks;
        let sectors = old_sectors.checked_sub(freed).ok_or(MountError::BadBlock)?;
        if account_quota { self.account_i_blocks_delta64(ino, old_sectors, sectors)?; }
        let mut ranges: Vec<_> = plan.tables.iter().map(|(lba, bytes)| (*lba * bs, bytes.len())).collect();
        ranges.push((offset, self.sb.inode_size as usize));
        let mut published_sectors = sectors;
        let publication = self.free_blocks_with_metadata_modify(&plan.freed, &ranges, |index, current| {
            if let Some((_, bytes)) = plan.tables.get(index) {
                current.copy_from_slice(bytes);
            } else {
                #[cfg(not(target_os = "oxide-kernel"))]
                self.check_inode_write_for_tests(ino)?;
                // The mapping owner changes only its map/size/count fields.
                // Other current inode fields survive this publication.
                current[0x28..0x28 + inode::I_BLOCK_LEN].copy_from_slice(&raw[0x28..0x28 + inode::I_BLOCK_LEN]);
                current[0x04..0x08].copy_from_slice(&(size as u32).to_le_bytes());
                current[0x6c..0x70].copy_from_slice(&((size >> 32) as u32).to_le_bytes());
                let sectors = inode::i_blocks(current, &self.sb)?.checked_sub(freed).ok_or(MountError::BadBlock)?;
                inode::set_i_blocks(current, &self.sb, sectors)?;
                published_sectors = sectors;
                if let Some(update) = meta { self.stamp_inode_meta_fields(current, update); }
                crate::csum::stamp_inode_csum(&self.sb, ino, current);
            }
            Ok(())
        });
        if let Err(error) = publication {
            return Err(if account_quota { self.rollback_i_blocks_delta64(ino, sectors, old_sectors, error) } else { error });
        }
        self.mark_inode_dirty(ino, true);
        Ok(published_sectors)
    }

    fn plan_legacy_removal(&self, raw: &mut [u8], range: Range<u64>) -> Result<LegacyRemoval, MountError> {
        let mut plan = LegacyRemoval::default();
        if range.is_empty() { return Ok(plan); }
        for logical in 0..DIRECT_BLOCKS {
            if !range.contains(&u64::from(logical)) { continue; }
            let off = 0x28 + logical as usize * 4;
            let physical = u64::from(u32::from_le_bytes(raw[off..off + 4].try_into().unwrap()));
            if physical == 0 { continue; }
            self.check_inode_blocks(physical, 1)?;
            plan.freed.push(physical);
            raw[off..off + 4].fill(0);
        }
        let ptrs = u64::from(self.sb.block_size / 4);
        if ptrs == 0 { return Err(MountError::BadBlock); }
        let mut base = u64::from(DIRECT_BLOCKS);
        let mut span = ptrs;
        for depth in 1..=3 {
            let off = 0x28 + (DIRECT_BLOCKS as usize + depth - 1) * 4;
            let root = u64::from(u32::from_le_bytes(raw[off..off + 4].try_into().unwrap()));
            if root != 0 && range.start < base + span && base < range.end
                && self.prune_legacy_range_node(root, depth, base, &range, ptrs, &mut plan)?
            {
                raw[off..off + 4].fill(0);
                plan.freed.push(root);
            }
            base += span;
            span = span.checked_mul(ptrs).ok_or(MountError::BadBlock)?;
        }
        Ok(plan)
    }

    /// Each affected existing table is read once. Zero/out-of-range pointers
    /// skip their entire logical span; only surviving changed tables publish.
    fn prune_legacy_range_node(&self, lba: u64, depth: usize, base: u64, range: &Range<u64>,
        ptrs: u64, plan: &mut LegacyRemoval) -> Result<bool, MountError>
    {
        self.check_inode_blocks(lba, 1)?;
        if !plan.visited.insert(lba) { return Err(MountError::BadBlock); }
        let mut bytes = self.read_metadata_block(lba)?;
        let span = (1..depth).fold(1u64, |n, _| n * ptrs);
        let mut remaining = 0usize;
        let mut changed = false;
        for slot in 0..ptrs as usize {
            let off = slot * 4;
            let child = u64::from(u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap()));
            if child == 0 { continue; }
            let first = base + slot as u64 * span;
            if first >= range.end || first + span <= range.start { remaining += 1; continue; }
            let empty = if depth == 1 {
                self.check_inode_blocks(child, 1)?;
                true
            } else { self.prune_legacy_range_node(child, depth - 1, first, range, ptrs, plan)? };
            if empty {
                plan.freed.push(child);
                bytes[off..off + 4].fill(0);
                changed = true;
            } else { remaining += 1; }
        }
        if changed && remaining != 0 { plan.tables.push((lba, bytes)); }
        Ok(remaining == 0)
    }
}
