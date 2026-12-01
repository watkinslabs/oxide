//! Locate the rightmost populated indirect leaf without enumerating sparse holes.
use core::ops::Range;
use crate::{Inode, Mount, MountError};
use super::DIRECT_BLOCKS;

impl Mount {
    /// Direct slots form one leaf. Indirect slots descend only through the
    /// highest potentially occupied branch; absent children skip their full span.
    pub(in crate::extent_rw) fn legacy_leaf_window(&self, raw: &Inode, range: &Range<u64>)
        -> Result<Option<Range<u64>>, MountError>
    {
        if range.is_empty() { return Ok(None); }
        let n = u64::from(self.sb.block_size / 4);
        if n == 0 { return Err(MountError::BadBlock); }
        let direct = u64::from(DIRECT_BLOCKS);
        let bases = [direct, direct + n, direct + n + n * n];
        for depth in (1..=3).rev() {
            let base = bases[depth - 1];
            let span = n.pow(depth as u32);
            if base >= range.end || base + span <= range.start { continue; }
            let off = (DIRECT_BLOCKS as usize + depth - 1) * 4;
            let block = u64::from(u32::from_le_bytes(raw.i_block[off..off + 4].try_into().unwrap()));
            if block == 0 { continue; }
            if let Some(window) = self.indirect_window(block, depth, base, n, range)? { return Ok(Some(window)); }
        }
        Ok(occupied(&raw.i_block[..DIRECT_BLOCKS as usize * 4], 0, range))
    }

    fn indirect_window(&self, block: u64, depth: usize, base: u64, n: u64, range: &Range<u64>)
        -> Result<Option<Range<u64>>, MountError>
    {
        self.check_inode_blocks(block, 1)?;
        let bytes = self.read_metadata_block(block)?;
        if depth == 1 { return Ok(occupied(&bytes, base, range)); }
        let span = n.pow((depth - 1) as u32);
        for (i, slot) in bytes.chunks_exact(4).enumerate().rev() {
            let first = base + i as u64 * span;
            if first >= range.end || first + span <= range.start { continue; }
            let child = u64::from(u32::from_le_bytes(slot.try_into().unwrap()));
            if child == 0 { continue; }
            if let Some(window) = self.indirect_window(child, depth - 1, first, n, range)? { return Ok(Some(window)); }
        }
        Ok(None)
    }
}

fn occupied(bytes: &[u8], base: u64, range: &Range<u64>) -> Option<Range<u64>> {
    let mut keys = None;
    for (i, slot) in bytes.chunks_exact(4).enumerate() {
        let key = base + i as u64;
        if range.contains(&key) && slot != [0; 4] { keys = Some(keys.map_or(key, |r: Range<u64>| r.start)..key + 1); }
    }
    keys
}
