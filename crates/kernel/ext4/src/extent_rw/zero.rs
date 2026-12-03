// Byte-range zeroing over physically allocated extents. Aligned ZERO_RANGE
// blocks change mapping state without writing their contents.

use crate::inode::{self, Inode};
use crate::mount::{Mount, MountError};

/// Byte ranges already visible if a later bounded edit fails. The two edge
/// writes and the aligned interior can become visible independently.
#[derive(Default)]
pub(crate) struct ZeroedBytes {
    pub(crate) head: core::ops::Range<u64>,
    pub(crate) blocks: core::ops::Range<u64>,
    pub(crate) tail: core::ops::Range<u64>,
}

impl Mount {
    /// Preserve bytes outside the request in a partially covered initialized
    /// block. A hole or unwritten block already supplies zeros.
    pub(super) fn zero_block_part(&self, inode: &Inode, pos: u64, count: u64)
        -> Result<(), MountError>
    {
        if count == 0 { return Ok(()); }
        let bs = self.sb.block_size as u64;
        let logical = (pos / bs) as u32;
        let physical = match self.resolve_pblock_run(inode, logical) {
            Ok((block, _)) => block,
            Err(MountError::NotFound) => return Ok(()),
            Err(e) => return Err(e),
        };
        let mut data = self.read_metadata_block(physical)?;
        let start = (pos % bs) as usize;
        data[start..start + count as usize].fill(0);
        self.write_data_byte_range(self.inode_data_mode(inode.mode, inode.i_flags), physical * bs, &data)
    }

    /// Zero partial blocks and update the aligned extent mappings. # C: O(blocks + extent-tree size)
    pub fn zero_range_inode(&self, ino: u32, offset: u64, len: u64, keep_size: bool, write_zeroes: bool)
        -> Result<(), MountError>
    {
        self.zero_range_progress(ino, offset, len, keep_size, write_zeroes, true, None,
            &mut ZeroedBytes::default())
    }

    /// # C: O(affected filesystem blocks + journal I/O)
    pub(crate) fn zero_range_progress(&self, ino: u32, offset: u64, len: u64, keep_size: bool,
        write_zeroes: bool, backing_edges: bool, crypt: Option<&fscrypt::Info>,
        done: &mut ZeroedBytes) -> Result<(), MountError>
    {
        if len == 0 { return Ok(()); }
        let end = offset.checked_add(len).ok_or(MountError::Inode(inode::InodeError::BadLen))?;
        let bs = self.sb.block_size as u64;
        self.preallocate_extents(self.preallocation_inode(ino)?, offset, len, true, None)?;
        let raw = self.read_inode(ino)?;
        let mut first = offset.div_ceil(bs);
        let after = end / bs;
        let left_end = end.min(first * bs);
        if backing_edges { self.zero_block_part(&raw, offset, left_end - offset)?; }
        done.head = offset..left_end;
        let right = left_end.max(after * bs);
        if backing_edges { self.zero_block_part(&raw, right, end - right)?; }
        done.tail = right..end;
        done.blocks = first * bs..first * bs;
        while first < after {
            let raw = self.read_inode(ino)?;
            let header = inode::parse_extent_header(&raw.i_block)?;
            let leaf = self.leaf_extents_for_insert(&raw.i_block, &header, first as u32)?;
            let entry = leaf.iter().find(|e| u64::from(e.block) <= first
                && first < u64::from(e.block) + u64::from(e.real_len())).ok_or(MountError::CorruptExtentTree)?;
            let physical = entry.start_lba() + first - u64::from(entry.block);
            let mut count = (after.min(u64::from(entry.block) + u64::from(entry.real_len())) - first) as u32;
            let scope = loop {
                let mut plan = crate::mount::budgets::CreditPlan::new(self);
                plan.add_inode(ino)?;
                let depth = usize::from(header.depth);
                let changes = entry.is_unwritten() == write_zeroes;
                if changes {
                    let splits = state_change_split_nodes(depth, u64::from(entry.block) == first,
                        entry.real_len(), count, write_zeroes);
                    plan.add_unknown_metadata(depth + splits)?;
                    plan.add_unknown_allocation_groups((splits + depth).min(self.sb.group_count() as usize))?;
                    plan.add_revokes(splits + depth)?;
                    if splits + depth != 0 { self.plan_inode_quota(&mut plan, ino)?; }
                    if entry.is_unwritten() && splits != 0 {
                        // A no-allocation conversion may initialize the rest of
                        // this record and update its pinned checkpoint aliases.
                        let state = self.state.lock();
                        let range = entry.start_lba()..entry.start_lba() + u64::from(entry.real_len());
                        let aliases = state.metadata_buffers.range(range).filter(|(lba, _)| state.metadata_pinned(**lba)).count();
                        plan.add_unknown_metadata(aliases)?;
                    }
                }
                if (write_zeroes || changes) && self.inode_data_mode(raw.mode, raw.i_flags).journals_data() {
                    plan.add_range(physical * bs, count as usize * bs as usize)?;
                }
                let credits = plan.finish()?;
                if self.journal_request_fits(credits)? { break self.begin_journal(credits)?; }
                if count == 1 { return Err(MountError::NoSpace); }
                count = count.div_ceil(2);
            };
            let result = (|| {
                if write_zeroes {
                    let mode = self.inode_data_mode(raw.mode, raw.i_flags);
                    for index in 0..count {
                        let zeros = alloc::vec![0; bs as usize];
                        let logical = (first + u64::from(index)) * bs;
                        self.write_plain_data_range(mode, (physical + u64::from(index)) * bs,
                            logical, &zeros, crypt)?;
                        if !entry.is_unwritten() { done.blocks.end += bs; }
                    }
                }
                if entry.is_unwritten() == write_zeroes {
                    let size = (!keep_size && write_zeroes).then_some(end.min(
                        (first + u64::from(count)) * bs));
                    self.set_extent_state(ino, &[(first as u32, count)], !write_zeroes, size)?;
                }
                Ok(())
            })();
            if result.is_ok() { done.blocks.end = (first + u64::from(count)) * bs; }
            scope.finish(result)?;
            first += u64::from(count);
        }
        if !keep_size && end > self.read_inode(ino)?.size { self.set_inode_size(ino, end)?; }
        Ok(())
    }
}

/// A partial state change may split the full insertion path and grow the root.
/// The largest initialized extent needs two records when marked unwritten.
fn state_change_split_nodes(depth: usize, from_start: bool, length: u32, count: u32, initialized: bool) -> usize {
    let representable = initialized || count < u32::from(super::EXTENT_LEN_MAX);
    if from_start && length == count && representable { 0 } else { depth + 2 }
}

#[cfg(test)]
mod credit_tests {
    use super::state_change_split_nodes;
    #[test]
    fn unwritten_length_limit_keeps_split_capacity_for_a_whole_written_extent() {
        assert_eq!(state_change_split_nodes(2, true, 32767, 32767, false), 0);
        assert_eq!(state_change_split_nodes(2, true, 32768, 32768, false), 4);
        assert_eq!(state_change_split_nodes(2, false, 32767, 1, true), 4);
    }
}
