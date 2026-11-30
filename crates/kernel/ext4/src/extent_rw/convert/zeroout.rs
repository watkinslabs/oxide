//! Finish a conversion without a metadata allocation when a split cannot fit.
use alloc::vec::Vec;
use crate::inode::{self, Extent, I_BLOCK_LEN};
use crate::mount::{Mount, MountError};

impl Mount {
    #[cold]
    pub(super) fn zeroout_conversion(&self, ino: u32, old_root: &[u8; I_BLOCK_LEN],
        nodes: &[u64], result: &[Extent], split_error: MountError) -> Result<(), MountError>
    {
        let (mut raw, _) = self.read_inode_bytes(ino)?;
        let di = inode::Inode::parse(&raw, &self.sb)?;
        if &di.i_block != old_root { return Err(split_error); }
        let eof = di.size.div_ceil(u64::from(self.sb.block_size));
        let mut zeroes = Vec::new();
        let root_changed = self.plan_unsplit_leaf(&mut raw[0x28..0x28 + I_BLOCK_LEN],
            result, eof, split_error, &mut zeroes)?;
        let mut leaves = Vec::new();
        for &lba in nodes {
            self.check_inode_blocks(lba, 1)?;
            let mut node = self.read_metadata_block(lba)?;
            if !crate::csum::verify_extent_block_csum(&self.sb, ino, di.generation, &node) {
                return Err(MountError::BadChecksum);
            }
            if self.plan_unsplit_leaf(&mut node, result, eof, split_error, &mut zeroes)? {
                leaves.push((lba, node));
            }
        }

        // Validate every range before changing any user data. Publish written
        // extent flags only after all previously hidden bytes have been zeroed.
        for (physical, blocks) in zeroes {
            self.zero_extent_blocks(&di, physical, blocks)?;
        }
        for (lba, mut leaf) in leaves {
            self.write_extent_block(ino, di.generation, lba, &mut leaf)?;
        }
        if root_changed { self.write_inode_bytes_data(ino, &raw)?; }
        Ok(())
    }

    fn plan_unsplit_leaf(&self, node: &mut [u8], result: &[Extent], eof: u64,
        split_error: MountError, zeroes: &mut Vec<(u64, u32)>) -> Result<bool, MountError>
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
                    zeroes.push((physical, count));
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
                let new = super::mk_extent(old.block, old.start_lba(), old.real_len(), unwritten);
                inode::write_inline_extent_slice(node, i, &new);
                changed = true;
            }
        }
        Ok(changed)
    }
}
