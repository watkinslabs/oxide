//! Find the next affected extent leaf using a logical key that survives a transaction restart.
use core::ops::Range;
use crate::{inode::{self, Inode}, Mount, MountError};
use super::tree::{read_extent_node, validate_extent_records};

impl Mount {
    /// Return the occupied logical span of the first or last intersecting leaf.
    /// Sparse gaps and unrelated subtrees never require a block-by-block scan.
    /// # C: O(depth × node fanout + intersecting empty boundaries)
    pub(in crate::extent_rw) fn extent_leaf_window(&self, raw: &Inode, range: Range<u64>,
        descending: bool) -> Result<Option<Range<u64>>, MountError> {
        let h = inode::parse_extent_header(&raw.i_block)?;
        if h.depth > inode::EXT4_MAX_EXTENT_DEPTH || h.max > 4 { return Err(MountError::CorruptExtentTree); }
        self.find_leaf_window(raw, &raw.i_block, h, 0..1u64 << 32, &range, descending)
    }

    fn find_leaf_window(&self, raw: &Inode, bytes: &[u8], h: inode::ExtentHeader,
        bounds: Range<u64>, range: &Range<u64>, descending: bool) -> Result<Option<Range<u64>>, MountError> {
        if range.is_empty() { return Ok(None); }
        if h.depth == 0 {
            let mut span: Option<Range<u64>> = None;
            validate_extent_records(self, (0..h.entries).map(|i| {
                let entry = inode::parse_inline_extent_slice(bytes, &h, i).ok_or(MountError::CorruptExtentTree)?;
                let start = u64::from(entry.block);
                let end = start + u64::from(entry.real_len());
                if start < bounds.start || end > bounds.end { return Err(MountError::CorruptExtentTree); }
                let lo = start.max(range.start);
                let hi = end.min(range.end);
                if lo < hi {
                    if let Some(span) = &mut span { span.end = hi; }
                    else { span = Some(lo..hi); }
                }
                Ok(entry)
            }))?;
            return Ok(span);
        }
        for n in 0..h.entries {
            let i = if descending { h.entries - 1 - n } else { n };
            let entry = inode::parse_extent_idx_slice(bytes, &h, i).ok_or(MountError::CorruptExtentTree)?;
            let end = if i + 1 < h.entries {
                u64::from(inode::parse_extent_idx_slice(bytes, &h, i + 1).ok_or(MountError::CorruptExtentTree)?.block)
            } else { bounds.end };
            if u64::from(entry.block) < bounds.start || end > bounds.end || end <= u64::from(entry.block) { return Err(MountError::CorruptExtentTree); }
            if range.start >= end || u64::from(entry.block) >= range.end { continue; }
            let child = read_extent_node(self, raw.ino, raw.generation, entry.leaf_lba(), h.depth - 1)?;
            let header = inode::parse_extent_header_slice(&child)?;
            if let Some(span) = self.find_leaf_window(raw, &child, header, u64::from(entry.block)..end, range, descending)? {
                return Ok(Some(span));
            }
        }
        Ok(None)
    }
}
