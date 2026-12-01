//! Finish a conversion without a metadata allocation when a split cannot fit.
use alloc::vec::Vec;
use crate::inode::{self, Extent};
use crate::mount::{Mount, MountError};

pub(in crate::extent_rw) enum ZeroRange { Initialize(u64, u32), Write(u64, u32) }

impl ZeroRange {
    pub(in crate::extent_rw) fn apply(&self, mount: &Mount, inode: &crate::inode::Inode) -> Result<(), MountError> {
        match *self {
            Self::Initialize(physical, blocks) => mount.initialize_unwritten_blocks(physical, blocks),
            Self::Write(physical, blocks) => mount.zero_extent_blocks(inode, physical, blocks),
        }
    }
}

impl Mount {
    /// Prepare allocation-free state flags and required zero ranges for one leaf.
    /// # C: O(leaf records + intersecting result records)
    pub(in crate::extent_rw) fn plan_unsplit_leaf(&self, node: &mut [u8], result: &[Extent], eof: u64,
        split_error: MountError, zeroes: &mut Vec<ZeroRange>) -> Result<bool, MountError>
    {
        let header = inode::parse_extent_header_slice(node)?;
        if header.depth != 0 { return Ok(false); }
        let mut changed = false;
        for i in 0..header.entries {
            let old = inode::parse_inline_extent_slice(node, &header, i).ok_or(MountError::CorruptExtentTree)?;
            let start = u64::from(old.block);
            let end = Self::extent_end(&old);
            let first = result.partition_point(|e| Self::extent_end(e) <= start);
            let segments = result[first..].iter().take_while(|e| u64::from(e.block) < end);
            let mut cursor = start;
            let mut converted = 0;
            let mut last_converted = 0;
            let mut largest_zero = 0;
            let save = zeroes.len();
            for e in segments {
                let lo = u64::from(e.block).max(start);
                let hi = Self::extent_end(e).min(end);
                let physical = old.start_lba() + lo - start;
                if lo != cursor || lo >= hi || physical != e.start_lba() + lo - u64::from(e.block) {
                    return Err(MountError::CorruptExtentTree);
                }
                cursor = hi;
                if e.is_unwritten() != old.is_unwritten() {
                    converted += hi - lo;
                    last_converted = hi;
                }
                if e.is_unwritten() {
                    let count = (hi - lo) as u32;
                    largest_zero = largest_zero.max(count);
                    zeroes.push(if old.is_unwritten() { ZeroRange::Initialize(physical, count) }
                        else { ZeroRange::Write(physical, count) });
                }
            }
            if cursor != end { return Err(MountError::CorruptExtentTree); }
            let whole = converted == u64::from(old.real_len());
            if converted == 0 || whole { zeroes.truncate(save); }
            if converted == 0 { continue; }
            if !whole && (end > eof.max(last_converted)
                || (!old.is_unwritten() && largest_zero > self.max_zeroout_blocks())) {
                return Err(split_error);
            }
            self.check_inode_blocks(old.start_lba(), u64::from(old.real_len()))?;
            let unwritten = whole && !old.is_unwritten();
            if unwritten && old.real_len() == u32::from(super::super::EXTENT_LEN_MAX) {
                return Err(split_error);
            }
            if unwritten != old.is_unwritten() {
                let new = super::super::records::extent_run(old.block, old.start_lba(), old.real_len(), unwritten);
                inode::write_inline_extent_slice(node, i, &new);
                changed = true;
            }
        }
        Ok(changed)
    }
}
