// Unwritten -> written extent conversion for the write path.
//
// A `fallocate(2)` preallocation maps its range as UNWRITTEN extents: the
// blocks are allocated but read as zeros, never as the stale bytes still on
// the media. Writing into that range has to make the written part initialized
// WITHOUT publishing the rest, and without paying for the whole preallocation.

mod zeroout;
mod initialize;
pub(super) use zeroout::ZeroRange;

use crate::mount::{Mount, MountError};

impl Mount {
    /// Evict inline storage before fs-verity appends its hidden tree. # C: O(file bytes)
    pub(crate) fn convert_inline_for_verity(&self, ino: u32,
        inode: &crate::inode::Inode) -> Result<(), MountError> {
        if inode.i_flags & crate::inode::EXT4_INLINE_DATA_FL == 0 { return Ok(()); }
        let credits = self.write_credits(ino, 0, 0)?;
        self.run_journaled(credits, |m| m.convert_inline_data(ino, inode, 0, &[]))
    }

    /// Convert inline storage before an encryption context is attached. # C: O(inline bytes)
    pub(crate) fn convert_inline_for_encryption(&self, ino: u32,
        inode: &crate::inode::Inode) -> Result<(), MountError> {
        if inode.i_flags & crate::inode::EXT4_INLINE_DATA_FL == 0 { return Ok(()); }
        let request = usize::try_from(inode.size.max(1)).map_err(|_| MountError::BadBlock)?;
        let (_, credits) = self.write_credit_window(ino, 0, request)?;
        self.run_journaled(credits, |m| m.convert_inline_data(ino, inode, 0, &[]))
    }

    /// Convert inline data to an extent file and apply the
    /// pending write. The caller is already inside the journal transaction
    /// opened by `write_at`; allocation and inode publication stay in the
    /// canonical extent inserter below, exactly as for an ordinary hole.
    /// # C: O(inline bytes + N extent allocations)
    pub(crate) fn convert_inline_data(
        &self, ino: u32, inode: &crate::inode::Inode, off: u64, data: &[u8],
    ) -> Result<(), MountError> {
        self.convert_inline_data_claimed(ino, inode, off, data, None)
    }

    pub(crate) fn convert_inline_data_claimed(
        &self, ino: u32, inode: &crate::inode::Inode, off: u64, data: &[u8], conversion: Option<&super::delalloc::Conversion>,
    ) -> Result<(), MountError> {
        let bs = self.sb.block_size as usize;
        let off = usize::try_from(off).map_err(|_| MountError::BlockIo)?;
        let end = off.checked_add(data.len()).ok_or(MountError::BlockIo)?;
        let old_len = usize::try_from(inode.size).unwrap_or(bs).min(bs);
        let mut block = alloc::vec![0u8; bs];
        let old = if old_len != 0 {
            crate::mount::inline::read_inline_data(self, inode, 0, old_len)?
        } else { alloc::vec::Vec::new() };
        let new_size = if inode.is_dir() {
            let parent = if old.len() >= 4 {
                u32::from_le_bytes([old[0], old[1], old[2], old[3]])
            } else { return Err(MountError::BlockIo); };
            let mut entries = alloc::vec::Vec::new();
            entries.push((inode.ino, crate::dir::DT_DIR, b".".to_vec()));
            entries.push((parent, crate::dir::DT_DIR, b"..".to_vec()));
            let first_end = old.len().min(crate::inode::I_BLOCK_LEN);
            collect_inline_dirents(&old[4..first_end], &mut entries)?;
            if old.len() > crate::inode::I_BLOCK_LEN {
                collect_inline_dirents(&old[crate::inode::I_BLOCK_LEN..], &mut entries)?;
            }
            let usable = crate::csum::dir_usable_len(&self.sb, bs);
            write_dir_entries(&entries, &mut block, usable)?;
            crate::csum::stamp_dirent_tail(&self.sb, ino, inode.generation, &mut block);
            bs as u64
        } else { conversion.map_or(inode.size.max(end as u64), |c| c.visible_size(inode.size)) };
        let (mut bytes, inode_byte_off) = self.read_inode_bytes(ino)?;
        let isize = self.sb.inode_size as usize;
        let extra = ibody_extra_isize(&bytes, isize);
        if extra != 0 {
            let hdr = crate::csum::EXT4_GOOD_OLD_INODE_SIZE + extra;
            let mut entries = crate::xattr::decode_ibody(&bytes, hdr, isize)?;
            entries.retain(|(name, _)| name != "system.data");
            crate::xattr::encode_ibody(&mut bytes, hdr, isize, &entries)
                .map_err(|_| MountError::NotExtents)?;
        }
        let flags = u32::from_le_bytes([bytes[0x20], bytes[0x21], bytes[0x22], bytes[0x23]]);
        let flags = (flags | crate::inode::EXT4_EXTENTS_FL)
            & !crate::inode::EXT4_INLINE_DATA_FL;
        bytes[0x20..0x24].copy_from_slice(&flags.to_le_bytes());
        let mut root = [0u8; crate::inode::I_BLOCK_LEN];
        crate::inode::write_extent_header(&mut root, &crate::inode::ExtentHeader {
            magic: crate::inode::EXT4_EXT_MAGIC, entries: 0, max: 4, depth: 0, generation: 0,
        });
        bytes[0x28..0x28 + crate::inode::I_BLOCK_LEN].copy_from_slice(&root);
        if inode.is_dir() {
            self.insert_logical_block_with_inode_bytes(
                ino, &mut bytes, inode_byte_off, 0, &block, new_size, false, false, None,
                self.sb.sectors_per_cluster(), true,
            )?;
        } else {
            self.write_inode_bytes(ino, &bytes)?;
            let first = off / bs;
            let after = end.div_ceil(bs);
            let prefix = (!old.is_empty() && (data.is_empty() || first != 0)).then_some(0);
            let touched = if data.is_empty() { 0..0 } else { first..after };
            for logical in prefix.into_iter().chain(touched) {
                let block_start = logical * bs;
                let block_end = block_start.saturating_add(bs);
                let mut data_block = alloc::vec![0u8; bs];
                let old_start = block_start.min(old.len());
                let old_end = block_end.min(old.len());
                if old_end > old_start {
                    data_block[old_start - block_start..old_end - block_start]
                        .copy_from_slice(&old[old_start..old_end]);
                }
                let write_start = off.max(block_start);
                let write_end = end.min(block_end);
                if write_end > write_start {
                    data_block[write_start - block_start..write_end - block_start]
                        .copy_from_slice(&data[write_start - off..write_end - off]);
                }
                let logical = u32::try_from(logical).map_err(|_| MountError::BadBlock)?;
                let physical = conversion.filter(|c| c.credit(logical, 1) != 0)
                    .map(|c| c.alloc_data(ino, logical, 0)).transpose()?;
                self.insert_logical_block_with_inode_bytes(
                    ino, &mut bytes, inode_byte_off, logical, &data_block,
                    new_size, false, false, physical, self.sb.sectors_per_cluster(), true,
                )?;
            }
        }
        Ok(())
    }

    /// Only an extent crossing a completed range boundary can require zeroing
    /// outside the user's data on split failure. Count its pinned redo aliases
    /// once even when two boundaries share an extent.
    /// # C: O(pinned aliases in the conversion range)
    pub(crate) fn conversion_aliases(&self, ino: u32, ranges: &[(u32, u32)]) -> Result<usize, MountError> {
        if !self.has_data_journal() { return Ok(0); }
        let raw = self.read_inode(ino)?;
        let header = crate::inode::parse_extent_header(&raw.i_block)?;
        let mut extents = alloc::collections::BTreeSet::new();
        for &(first, len) in ranges {
            if len == 0 { continue; }
            let last = first.checked_add(len - 1).ok_or(MountError::BadBlock)?;
            for boundary in [first, last] {
                let leaf = self.leaf_extents_for_insert(&raw.i_block, &header, boundary)?;
                if let Some(e) = leaf.iter().find(|e| e.is_unwritten() && boundary >= e.block &&
                    boundary - e.block < e.real_len()) {
                    if e.block < first || u64::from(e.block) + u64::from(e.real_len()) > u64::from(last) + 1 {
                        extents.insert((e.start_lba(), u64::from(e.real_len())));
                    }
                }
            }
        }
        let state = self.state.lock();
        Ok(extents.into_iter().map(|(lba, len)| state.metadata_buffers.range(lba..lba + len)
            .filter(|(block, _)| state.metadata_pinned(**block)).count()).sum())
    }

    /// End-I/O can run after another writer has split the in-memory extent
    /// snapshot. Allow one maximum-depth path per completed logical block.
    /// # C: O(mapped blocks × tree depth)
    pub(crate) fn dio_completion_credits(&self, ino: u32, blocks: usize, detached: bool, aliases: usize)
        -> Result<crate::JournalCredits, MountError> {
        if !self.has_data_journal() || blocks == 0 { return Ok(crate::JournalCredits::ZERO); }
        let mut plan = crate::mount::budgets::CreditPlan::new(self);
        self.plan_mapping_growth(&mut plan, ino, blocks)?;
        plan.add_unknown_metadata(aliases)?;
        if blocks != 0 {
            if detached { self.plan_possible_quota(&mut plan)?; }
            else { self.plan_inode_quota(&mut plan, ino)?; }
        }
        plan.finish()
    }

    /// Convert completed direct-I/O blocks from unwritten to initialized
    /// without zeroing them. The caller has already written every block in
    /// `ranges`; this is the metadata half of Linux's DIO `end_io` owner.
    /// # C: O(extents + range boundaries) + O(1) journal transaction
    #[cfg(test)]
    pub(crate) fn convert_unwritten_range(
        &self, ino: u32, ranges: &[(u32, u32)],
    ) -> Result<(), MountError> {
        if !ranges.iter().any(|&(_, blocks)| blocks != 0) { return Ok(()); }
        let convert = |m: &Self| {
            m.ordered_data_completed();
            m.set_extent_state(ino, ranges, false, None)
        };
        if self.current_handle() { return self.run_journaled_joined(convert); }
        let blocks = ranges.iter().try_fold(0usize, |n, r| n.checked_add(r.1 as usize)).ok_or(MountError::BadBlock)?;
        let aliases = self.conversion_aliases(ino, ranges)?;
        self.run_journaled_deferred(self.dio_completion_credits(ino, blocks, false, aliases)?, convert)
    }

    /// While the request was on the device adjacent extents may have changed.
    /// A split failure can use its zeroout fallback only within the alias
    /// allowance reserved at submission. Conversion itself needs no new grant.
    /// # C: O(converted runs and touched extent paths)
    pub(crate) fn complete_dio_conversion(&self, ino: u32, ranges: &[(u32, u32)], aliases: usize)
        -> Result<(), MountError> {
        self.ordered_data_completed();
        self.mutate_extent_range_if(ino, super::punch::Change::State { ranges, unwritten: false },
            None, None, true, || self.conversion_aliases(ino, ranges).map(|needed| needed <= aliases)).map(|_| ())
    }

    /// Publish the metadata half of one completed hardware-atomic write. The
    /// unwritten-state transition and EOF share one journal transaction, so a
    /// replay exposes either the complete old logical range or the complete
    /// new range. # C: O(extent paths + one inode)
    pub(crate) fn complete_atomic_write(&self, ino: u32, ranges: &[(u32, u32)], size: u64)
        -> Result<(), MountError> {
        let blocks = ranges.iter().try_fold(0usize, |n, range|
            n.checked_add(range.1 as usize)).ok_or(MountError::BadBlock)?;
        let aliases = self.conversion_aliases(ino, ranges)?;
        let credits = self.dio_completion_credits(ino, blocks.max(1), false, aliases)?;
        self.run_journaled_deferred(credits, |m| {
            m.ordered_data_completed();
            if !ranges.is_empty() {
                m.set_extent_state(ino, ranges, false, None)?;
            }
            m.set_inode_size(ino, size)
        })
    }

    pub(super) fn set_extent_state(&self, ino: u32, ranges: &[(u32, u32)], unwritten: bool,
        size: Option<u64>)
        -> Result<(), MountError>
    {
        if !ranges.iter().any(|&(_, len)| len != 0) { return Ok(()); }
        self.mutate_extent_range(ino, super::punch::Change::State { ranges, unwritten },
            size, None, true).map(|_| ())
    }

    /// Blocks convertible by zeroing rather than splitting, for this block size.
    /// # C: O(1)
    pub(crate) fn max_zeroout_blocks(&self) -> u32 {
        let bytes = u64::from(self.extent_max_zeroout_kb()) * 1024;
        (bytes / u64::from(self.sb.block_size.max(1))) as u32
    }

    /// Make `file_blk` initialized within its unwritten extent.
    ///
    /// A small extent wholly inside the resulting EOF may be zeroed and
    /// converted whole. An extent crossing EOF or the zeroout size limit
    /// is split at the written block. The converted blocks are zeroed first, so a
    /// caller that writes only part of it cannot expose the stale media bytes
    /// underneath — the guarantee the unwritten flag was carrying.
    ///
    /// No-op when `file_blk` maps to a written extent or a hole. Buffered
    /// writeback joins its existing handle; DAX iomap-style preparation opens
    /// the conversion handle here, matching the reference's allocation owner
    /// instead of exposing a handle precondition to the DAX caller. Unaliased
    /// initialization precedes replayable mapping publication; old redo aliases
    /// retain zero replacement through the canonical journal buffer owner.
    /// # C: O(extent aliases + converted blocks) metadata and zero I/O
    /// Check the already-loaded extent snapshot before touching the inode
    /// table again. Returns whether conversion changed the extent tree; the
    /// caller can refresh its snapshot only in that case. # C: O(1) when written/hole
    pub(crate) fn convert_unwritten_at_cached(
        &self, ino: u32, file_blk: u32, inode: &crate::inode::Inode,
    ) -> Result<bool, MountError> {
        if self.current_handle() {
            return self.convert_unwritten_at_cached_inner(ino, file_blk, inode);
        }
        let range = [(file_blk, 1)];
        let aliases = self.conversion_aliases(ino, &range)?;
        let credits = self.dio_completion_credits(ino, 1, false, aliases)?;
        self.run_journaled(credits, |mount| {
            mount.convert_unwritten_at_cached_inner(ino, file_blk, inode)
        })
    }

    fn convert_unwritten_at_cached_inner(
        &self, ino: u32, file_blk: u32, inode: &crate::inode::Inode,
    ) -> Result<bool, MountError> {
        // Legacy indirect mappings have no extent records to convert.  Their
        // initialized/uninitialized state is represented by the pointer tree,
        // and the indirect mapper is the owner of that format.
        if inode.i_flags & crate::inode::EXT4_EXTENTS_FL == 0 {
            return Ok(false);
        }
        let hdr = crate::inode::parse_extent_header(&inode.i_block)?;
        let leaf = if hdr.depth == 0 { None } else {
            match self.external_leaf(inode, hdr, file_blk) {
                Ok(leaf) => Some(leaf),
                Err(MountError::NotFound) => return Ok(false),
                Err(e) => return Err(e),
            }
        };
        let (entries, slice) = leaf.as_ref().map_or((hdr, inode.i_block.as_slice()), |(_, buf, hdr)| (*hdr, buf.as_slice()));
        let Some(extent) = (0..entries.entries).find_map(|i| {
            let e = crate::inode::parse_inline_extent_slice(slice, &entries, i)?;
            (e.is_unwritten() && file_blk >= e.block && file_blk - e.block < e.real_len()).then_some(e)
        }) else { return Ok(false) };
        let (es, phys, len) = (extent.block, extent.start_lba(), extent.real_len());
        let eof_blocks = inode.size.div_ceil(u64::from(self.sb.block_size))
            .max(u64::from(file_blk) + 1);
        let split = len > self.max_zeroout_blocks() || u64::from(es) + u64::from(len) > eof_blocks;

        // Zero only what actually becomes written: the whole run when it is
        // small enough to convert wholesale, otherwise just the target block.
        let (zero_from, zero_len) = if split { (file_blk, 1) } else { (es, len) };
        self.initialize_unwritten_blocks(phys + (zero_from - es) as u64, zero_len)?;

        // Conversion shares the range editor: only the intersecting leaf and
        // changed index path participate, without rebuilding unrelated nodes.
        self.set_extent_state(ino, &[(zero_from, zero_len)], false, None)?;
        Ok(true)
    }

    /// Logical zero writes retain the inode's data mode, including redo for
    /// initialized contents. Unwritten initialization has a separate I/O contract.
    /// # C: O(len) block I/O
    pub(super) fn zero_extent_blocks(&self, inode: &crate::inode::Inode, start_lba: u64, len: u32) -> Result<(), MountError> {
        let bs = self.sb.block_size as usize;
        let zero = alloc::vec![0u8; bs];
        for i in 0..len as u64 {
            self.write_data_byte_range(self.inode_data_mode(inode.mode, inode.i_flags), (start_lba + i) * (bs as u64), &zero)?;
        }
        Ok(())
    }
}

fn collect_inline_dirents(
    bytes: &[u8], out: &mut alloc::vec::Vec<(u32, u8, alloc::vec::Vec<u8>)>,
) -> Result<(), MountError> {
    let mut off = 0usize;
    while off < bytes.len() {
        let (entry, next) = crate::dir::next_entry(bytes, off).map_err(MountError::Dir)?;
        if entry.inode != 0 {
            out.push((entry.inode, entry.file_type, entry.name.to_vec()));
        }
        off = next;
    }
    Ok(())
}

fn write_dir_entries(
    entries: &[(u32, u8, alloc::vec::Vec<u8>)], block: &mut [u8], usable: usize,
) -> Result<(), MountError> {
    let mut off = 0usize;
    for (idx, (ino, file_type, name)) in entries.iter().enumerate() {
        let actual = crate::dir::entry_actual_len(name.len() as u8);
        let rec_len = if idx + 1 == entries.len() { usable - off } else { actual };
        if name.len() > 255 || rec_len < actual || rec_len > u16::MAX as usize {
            return Err(MountError::Dir(crate::dir::DirError::BadNameLen));
        }
        block[off..off + 4].copy_from_slice(&ino.to_le_bytes());
        block[off + 4..off + 6].copy_from_slice(&(rec_len as u16).to_le_bytes());
        block[off + 6] = name.len() as u8;
        block[off + 7] = *file_type;
        block[off + 8..off + 8 + name.len()].copy_from_slice(name);
        off += rec_len;
    }
    if off != usable { return Err(MountError::Dir(crate::dir::DirError::Overrun)); }
    Ok(())
}

fn ibody_extra_isize(raw: &[u8], inode_size: usize) -> usize {
    if inode_size <= crate::csum::EXT4_GOOD_OLD_INODE_SIZE { return 0; }
    let extra = u16::from_le_bytes([raw[0x80], raw[0x81]]) as usize;
    if crate::csum::EXT4_GOOD_OLD_INODE_SIZE + extra + 4 > inode_size { 0 } else { extra }
}
