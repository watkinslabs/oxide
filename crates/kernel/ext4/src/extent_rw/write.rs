use alloc::vec::Vec;
use alloc::collections::BTreeMap;

use crate::inode;
use crate::extent_rw::meta::InodeMetaUpdate;
use crate::mount::{Mount, MountError};

use super::collect::PhysRun;

mod mapped;
mod implied;
mod preallocate;
mod entry;

#[cfg(test)]
#[path = "write/tests.rs"]
mod tests;
#[cfg(test)]
mod charge_tests;

pub(super) struct ReservedRun {
    logical_start: u32,
    blocks: Vec<u64>,
    charge_blocks: Vec<u32>,
    from_inode_pa: bool,
    from_group_pa: bool,
    implied_cluster: bool,
    group_cpu: Option<usize>,
    group_reservation: Vec<u64>,
    inode_lease: Option<crate::balloc::prealloc::InodePaLease>,

}
const GROUP_PREALLOC_MAX_REQUEST: u32 = 16;

fn allocation_charges(cluster_ratio: u32, blocks: &[u64]) -> Vec<u32> {
    let mut previous = None;
    blocks.iter().map(|&block| {
        let cluster = block / u64::from(cluster_ratio);
        let charge = if previous == Some(cluster) { 0 } else { cluster_ratio };
        previous = Some(cluster);
        charge
    }).collect()
}

/// Reserve each contiguous logical hole in one Linux-shaped mballoc request.
/// An existing extent terminates a request; physical contiguity must never be
/// claimed across a mapped logical block. # C: O(N_extents + N_hole_runs)
fn reserve_hole_runs(m: &Mount, first: u32, last: u32, extents: &[PhysRun], ino: u32,
    current_size: u64, preallocate: bool, conversion: Option<&super::delalloc::Conversion<'_>>) -> Result<Vec<ReservedRun>, MountError>
{
    let mut runs = Vec::new();
    let mut cursor = first as u64;
    let end = last as u64;
    let is_mapped = |lb: u32| {
        extents.iter().any(|r| {
            let start = r.logical as u64;
            lb as u64 >= start && (lb as u64) < start + r.len as u64
        })
    };
    while cursor <= end {
        let lb = cursor as u32;
        if is_mapped(lb) {
            cursor += 1;
            continue;
        }
        let start = cursor;
        while cursor <= end && !is_mapped(cursor as u32) { cursor += 1; }
        let count = (cursor - start) as u32;
        if let Some(blocks) = implied::implied_cluster_blocks(&m.sb, extents, start as u32, count) {
            let used = blocks.len() as u32;
            let charge_blocks = alloc::vec![0; blocks.len()];
            runs.push(ReservedRun { logical_start: start as u32, blocks,
                charge_blocks,
                from_inode_pa: false, from_group_pa: false, implied_cluster: true,
                group_cpu: None, group_reservation: Vec::new(), inode_lease: None });
            cursor = start + u64::from(used);
            continue;
        }
        if preallocate {
            if let Some(lease) = m.peek_inode_prealloc(ino, start as u32, count) {
                if !lease.blocks().is_empty() {
                    let blocks = lease.blocks().to_vec();
                    let charge_blocks = allocation_charges(m.sb.cluster_ratio, &blocks);
                    let used = blocks.len() as u32;
                    runs.push(ReservedRun { logical_start: start as u32, blocks, charge_blocks,
                        from_inode_pa: true, from_group_pa: false,
                        implied_cluster: false, group_cpu: None,
                        group_reservation: Vec::new(), inode_lease: Some(lease) });
                    cursor = start + u64::from(used);
                    continue;
                }
            }
        }
        // Linux derives the allocation context's goal from the inode's
        // neighbouring extent, so a fallocate on an existing file stays near
        // that file instead of restarting every multiblock request at group 0.
        let goal_phys = extents.iter().rev().find(|r| u64::from(r.logical) <= start)
            .and_then(|r| r.phys.checked_add(u64::from(r.len)))
            .or_else(|| extents.first().map(|r| r.phys));
        let hint = goal_phys.map(|phys| m.group_of_block(phys)).unwrap_or(0);
        let group_prealloc = preallocate
            && m.mb_group_prealloc() != 0
            && count <= GROUP_PREALLOC_MAX_REQUEST
            && super::prealloc::group_prealloc_eligible(
                m.sb.block_size as u64, current_size, start as u32, count, m.mb_stream_req());
        // Linux captures the locality-group pointer before mballoc can block;
        // retain that owner for a fresh PA tail even if this task migrates
        // before the reservation is published.
        let group_owner = group_prealloc.then(crate::balloc::prealloc::locality_cpu);
        if group_prealloc {
            if let Some((group_cpu, _pa_group, blocks, group_reservation)) = m.peek_group_prealloc_owner(
                count, goal_phys.unwrap_or_else(|| crate::balloc::group_first_block(&m.sb, hint))) {
                let charge_blocks = allocation_charges(m.sb.cluster_ratio, &blocks);
                runs.push(ReservedRun { logical_start: start as u32, blocks, charge_blocks,
                    from_inode_pa: false, from_group_pa: true,
                    implied_cluster: false, group_cpu: Some(group_cpu), group_reservation,
                    inode_lease: None });
                cursor = start + u64::from(count);
                continue;
            }
        }
        let (allocation_start, reserve_count, mut normalized) = if preallocate {
            let (normalized_start, normalized_end) = super::prealloc::normalized_range(
                m.sb.block_size as u64, current_size, start as u32, count,
                m.sb.blocks_per_group);
            let (normalized_start, normalized_end) = m.adjust_inode_prealloc_range(
                ino, start as u32, normalized_start, normalized_end);
            let normalized_clear = count > GROUP_PREALLOC_MAX_REQUEST
                && normalized_start <= start
                && normalized_end >= start + u64::from(count)
                && !extents.iter().any(|r| {
                    let extent_start = u64::from(r.logical);
                    let extent_end = extent_start + u64::from(r.len);
                    extent_start < normalized_end && normalized_start < extent_end
                });
            if normalized_clear {
                (normalized_start, normalized_end.saturating_sub(normalized_start)
                    .min(u64::from(u32::MAX)) as u32, true)
            } else {
                (start, count, false)
            }
        } else { (start, count, false) };
        let reserve_count = if normalized {
            reserve_count
        } else if preallocate {
            count.saturating_add(if group_prealloc {
                m.mb_group_prealloc_blocks()
            } else { super::prealloc::tail_blocks(m.sb.block_size as u64, current_size, start as u32, count) })
        } else { count };
        let normalized_prefix = start.saturating_sub(allocation_start) as usize;
        let mut flags = m.data_reserve_flags(ino);
        flags.delayed = conversion.map_or(0, |c| c.credit(start as u32, count));
        // Advisory data preallocation must not cover the metadata reserve.
        // Existing PAs are bitmap-free, so include their masks; delayed credits
        // restore this request's already-admitted data blocks to the limit.
        let pa_limit = u32::try_from(m.unclaimed_free_blocks()
            .saturating_add(u64::from(flags.delayed))
            .saturating_sub(m.metadata_floor(flags))
            .saturating_sub(u64::from(m.prealloc_free_blocks())))
            .unwrap_or(u32::MAX).max(count);
        let stream_ino = if preallocate && !group_prealloc { Some(ino) } else { None };
        let allocation = |reserve_count: u32, offset: u32| {
            if preallocate {
                let owner = group_owner.map(crate::balloc::prealloc::PreallocOwner::Group)
                    .unwrap_or(crate::balloc::prealloc::PreallocOwner::Inode(ino));
                m.alloc_data_with_prealloc(stream_ino, hint, reserve_count.min(pa_limit), flags, goal_phys,
                    crate::balloc::prealloc::PreallocRequest { owner, logical: start as u32,
                        offset, requested: count })
            } else {
                m.alloc_blocks_for_inode_goal(
                    stream_ino, hint, reserve_count, flags, goal_phys, Some(allocation_start as u32))
            }
        };
        let mut allocated = allocation(reserve_count, normalized_prefix as u32);
        if matches!(&allocated, Err(MountError::NoSpace)) && group_prealloc {
            // A stripe-rounded locality request is a preference. Retry with
            // progressively smaller group PAs before accepting an exact run;
            // Linux mballoc can shorten a PA when a full group reservation
            // does not fit in one free extent.
            let mut tail = m.mb_group_prealloc_blocks() / 2;
            while tail != 0 {
                let candidate = count.saturating_add(tail);
                allocated = allocation(candidate, 0);
                if allocated.is_ok() { break; }
                tail /= 2;
            }
        }
        if matches!(&allocated, Err(MountError::NoSpace)) && reserve_count != count {
            normalized = false;
            allocated = allocation(count, 0);
        }
        match allocated {
            Ok(blocks) => {
                // The run's leading blocks belong to the caller only when the
                // request was normalized; the slice below has to use the same
                // offset the length is measured from. Read from one place: the
                // slice took its start from the normalized prefix while its end
                // was measured from zero, which disagreed whenever
                // normalization was off.
                // A grant shorter than the normalized shape is not that shape:
                // its blocks are all the caller's, with no leading reservation
                // to skip. Keeping the prefix here can leave nothing for the
                // request itself, and a zero-length run advances no cursor.
                let short = blocks.len() < normalized_prefix + count as usize;
                let prefix_len = if normalized && !short { normalized_prefix } else { 0 };
                // What the allocator granted. On a fragmented volume the last
                // resort hands back the longest run it could find, which is
                // shorter than what was asked for.
                let requested = core::cmp::min(
                    count as usize, blocks.len().saturating_sub(prefix_len));
                if requested == 0 {
                    #[cfg(any(feature = "debug-boot", feature = "debug-eio"))]
                    crate::balloc::log_alloc_no_space(b"reserve-zero-grant",
                        u64::from(count), blocks.len() as u64, prefix_len as u64);
                    m.free_unpublished_blocks(&blocks)?;
                    return Err(MountError::NoSpace);
                }
                if let Some(c) = conversion { c.planned(start as u32, requested as u32); }
                let request_end = prefix_len + requested;
                let selected = blocks[prefix_len..request_end].to_vec();
                let charge_blocks = allocation_charges(m.sb.cluster_ratio, &selected);
                runs.push(ReservedRun { logical_start: start as u32,
                    blocks: selected, charge_blocks, from_inode_pa: false,
                    from_group_pa: false, implied_cluster: false,
                    group_cpu: None, group_reservation: Vec::new(), inode_lease: None });
                // A short grant leaves the rest of this hole unmapped; come
                // back for it rather than reporting the whole write failed.
                if (requested as u32) < count { cursor = start + requested as u64; }
            }
            Err(e) => {
                let mut unpublished = Vec::new();
                for run in &runs {
                    if !run.from_inode_pa && !run.from_group_pa && !run.implied_cluster {
                        unpublished.extend_from_slice(&run.blocks);
                    }
                }
                restore_group_reservations(m, &runs);
                if let Err(cleanup) = m.free_unpublished_blocks(&unpublished) {
                    return Err(cleanup);
                }
                return Err(e);
            }
        }
    }
    Ok(runs)
}

fn take_reserved(runs: &[ReservedRun], offsets: &mut [usize], lb: u32)
    -> Option<(u64, bool, bool, bool, Option<usize>, u32, bool)> {
    for (idx, run) in runs.iter().enumerate() {
        if lb < run.logical_start { break; }
        let at = (lb - run.logical_start) as usize;
        if at < run.blocks.len() {
            if offsets[idx] != at { return None; }
            offsets[idx] += 1;
            let cleanup_cluster = !run.from_inode_pa && !run.from_group_pa
                && !run.implied_cluster && run.charge_blocks[at] != 0;
            return Some((run.blocks[at], run.from_inode_pa, run.from_group_pa,
                run.implied_cluster, run.group_cpu, run.charge_blocks[at], cleanup_cluster));
        }
    }
    None
}

fn consume_inode_reservation(runs: &[ReservedRun], logical: u32, physical: u64) {
    for run in runs {
        if logical < run.logical_start { break; }
        if logical - run.logical_start < run.blocks.len() as u32 {
            if let Some(lease) = &run.inode_lease { lease.consume(physical); }
            break;
        }
    }
}

fn restore_group_reservations(m: &Mount, runs: &[ReservedRun]) {
    for run in runs {
        if !run.from_group_pa || run.group_reservation.is_empty() { continue; }
        let cpu = run.group_cpu.unwrap_or_else(crate::balloc::prealloc::locality_cpu);
        m.restore_group_prealloc_on_cpu(cpu, m.group_of_block(run.group_reservation[0]),
            run.group_reservation.clone());
    }
}

impl Mount {
    fn rollback_allocated_logical_blocks(&self, ino: u32, old_size: u64, blocks: &[u32])
        -> Result<(), MountError>
    {
        let mut first_err = None;
        // Each completed range publication owns physical and quota release;
        // a failed removal retains its original allocation and charge.
        for &lb in blocks.iter().rev() {
            // Only newly mapped extent blocks enter this undo list. Remove the
            // entire allocation even when KEEP_SIZE puts it past the visible EOF.
            let removed = self.run_journaled_joined(|m| {
                m.release_inode_prealloc(ino)?;
                m.remove_extent_blocks(ino, lb, lb)
            });
            match removed {
                Ok(_) => {},
                Err(e) => {
                    self.filesystem_error(e, crate::mount::ErrorPhase::Cleanup, crate::mount::ErrorDisposition::Abort);
                    first_err.get_or_insert(e);
                }
            }
        }
        if let Err(e) = self.set_inode_size(ino, old_size) {
            if first_err.is_none() { first_err = Some(e); }
        }
        match first_err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }
    /// Write a list of `(physical_block, block_bytes)` in COALESCED runs: sort
    /// by physical block, then issue ONE `write_byte_range` per maximal run of
    /// contiguous physical blocks (capped at the device's max request so the
    /// virtio-blk bounce buffer isn't overrun). Collapses a fresh sequential
    /// file's per-4KB-block writes (contiguous by the allocator) into ~one
    /// request per 128KB — the systemd-hwdb fsync-stall fix. Data-only: callers
    /// must have already mapped the WRITTEN extents (data=ordered — the writes
    /// land before the batch commit persists the metadata).
    /// # C: O(N log N) sort + O(N/COALESCE) device requests
    fn flush_pending_data_writes(&self, inode: &inode::Inode,
        mut pending: alloc::vec::Vec<(u64, u32, alloc::vec::Vec<u8>)>,
        crypt: Option<&fscrypt::Info>) -> Result<(), MountError> {
        if pending.is_empty() { return Ok(()); }
        let bs = self.sb.block_size as u64;
        // Match the virtio-blk single-request data cap (BOUNCE_DATA_BYTES) so
        // one coalesced write is one device op; a larger run splits here.
        let max_blocks = ((super::DATA_WRITE_CLUSTER_BYTES as u64) / bs).max(1);
        // The stable slice sort is correct for duplicate physical blocks
        // (last submission wins), but its driftsort scratch frame is several
        // KiB and is live through this already deep UMH/ext4 path. A tree
        // gives the same ordered, last-write-wins result without putting the
        // sorting algorithm's frame on the kernel stack.
        let mut ordered = BTreeMap::new();
        for (phys, logical, data) in pending.drain(..) { ordered.insert(phys, (logical, data)); }
        let mut pending: alloc::vec::Vec<_> = ordered.into_iter().collect();
        let mut i = 0usize;
        while i < pending.len() {
            let start = pending[i].0;
            let logical = pending[i].1.0;
            let mut buf = core::mem::take(&mut pending[i].1.1);
            let mut next = start + 1;
            let mut j = i + 1;
            let request_blocks = crypt.map_or(max_blocks, |info| info.limit_io_blocks(u64::from(logical), max_blocks));
            while j < pending.len() && pending[j].0 == next
                && pending[j].1.0 == logical + (next - start) as u32
                && (next - start) < request_blocks {
                buf.extend_from_slice(&pending[j].1.1);
                next += 1;
                j += 1;
            }
            self.write_plain_data_range(self.inode_data_mode(inode.mode, inode.i_flags), start * bs,
                u64::from(logical) * bs, &buf, crypt)?;
            i = j;
        }
        Ok(())
    }

    /// Patch the on-disk inode `i_size` field directly.
    /// # C: O(1) I/O
    pub fn set_inode_size(&self, ino: u32, size: u64) -> Result<(), MountError> {
        self.set_inode_size_with_meta(ino, size, None)
    }

    pub(crate) fn set_inode_size_with_meta(&self, ino: u32, size: u64, meta: Option<InodeMetaUpdate>)
        -> Result<(), MountError>
    {
        self.set_inode_size_with_meta_count(ino, size, meta).map(|_| ())
    }

    /// Return the accounting from the same guarded inode image as EOF publication.
    /// # C: O(1) metadata publication
    pub(crate) fn set_inode_size_with_meta_count(&self, ino: u32, size: u64, meta: Option<InodeMetaUpdate>)
        -> Result<u64, MountError>
    {
        let offset = self.inode_byte_offset(ino)?;
        let mut sectors = 0;
        self.metadata_modify_ranges(&[(offset, self.sb.inode_size as usize)], |_, bytes| {
            #[cfg(not(target_os = "oxide-kernel"))]
            self.check_inode_write_for_tests(ino)?;
            sectors = inode::i_blocks(bytes, &self.sb)?;
            bytes[0x04..0x08].copy_from_slice(&(size as u32).to_le_bytes());
            bytes[0x6C..0x70].copy_from_slice(&((size >> 32) as u32).to_le_bytes());
            if let Some(meta) = meta { self.stamp_inode_meta_fields(bytes, meta); }
            crate::csum::stamp_inode_csum(&self.sb, ino, bytes);
            Ok(())
        })?;
        self.mark_inode_dirty(ino, true);
        Ok(sectors)
    }

    /// Random-access write: `data` lands at byte offset `off` in
    /// the file at `ino`, extending the file (with zero-filled
    /// blocks if needed) when `off + data.len() > i_size`. Existing
    /// blocks touched by the write are RMW'd in-place. The trailing
    /// `i_size` is set to `max(prev_size, off + data.len())`.
    /// Caller invalidates any page cache.
    /// # C: O(file growth + N_blocks_in_range) I/O
    pub fn write_at(&self, ino: u32, off: u64, data: &[u8]) -> Result<(), MountError> {
        self.write_at_crypt(ino, off, data, None)
    }

    /// Write a page-cache cluster inside the active writeback transaction.
    /// # C: O(file growth + N_blocks_in_range) I/O
    pub(crate) fn write_at_joined(&self, ino: u32, off: u64, data: &[u8],
        conversion: &super::delalloc::Conversion, crypt: Option<&fscrypt::Info>) -> Result<(), MountError> {
        self.run_journaled_joined(|m| {
            let sectors = m.write_at_inner(ino, off, data, Some(conversion), crypt)?;
            conversion.finish_quota_with_blocks(sectors)
        })
    }

    /// Allocate the blocks touched by a buffered write when delayed allocation
    /// is disabled. Keep them unwritten until page writeback supplies data, so
    /// metadata publication cannot expose stale media contents. Carry the
    /// journal-visible inode image through the range: the old loop reread the
    /// inode table once per block. # C: O(N_blocks × N_extents) + 1 inode read
    pub(crate) fn prepare_nodelalloc(&self, ino: u32, off: u64, len: usize, transfer: &super::delalloc::Conversion) -> Result<(), MountError> {
        if len == 0 { return Ok(()); }
        let raw = self.read_inode(ino)?;
        let end = off.checked_add(len as u64).ok_or(MountError::Inode(inode::InodeError::BadLen))?;
        if raw.i_flags & inode::EXT4_INLINE_DATA_FL != 0 {
            if crate::mount::inline::fits(self, ino, raw.size.max(end))? { return Ok(()); }
            self.convert_inline_data_claimed(ino, &raw, 0, &[], Some(transfer))?;
        } else if raw.i_flags & inode::EXT4_EXTENTS_FL == 0 {
            return self.prepare_legacy_blocks(ino, off, len as u64, true, Some(transfer));
        }
        let bs = self.sb.block_size as u64;
        let first = off / bs;
        let last = (end - 1) / bs;
        if last > u32::MAX as u64 { return Err(MountError::Inode(inode::InodeError::BadLen)); }
        self.run_journaled_joined(|m| {
            let (mut inode_bytes, inode_byte_off) = m.read_inode_bytes(ino)?;
            let mut allocated = Vec::new();
            let mut charged_clusters = alloc::collections::BTreeSet::new();
            let result = (|| {
                for logical in first..=last {
                    // This working image carries each published extent edit. Its
                    // inode checksum is stamped on the journalled copy; the
                    // external extent nodes still verify against the real ino.
                    let mut inode = m.parse_inode(&inode_bytes)?;
                    inode.ino = ino;
                    let logical = logical as u32;
                    match m.lookup_block_run(&inode, logical, true) {
                        Ok(_) => continue,
                        Err(MountError::NotFound) => {},
                        Err(e) => return Err(e),
                    }
                    let physical = if transfer.credit(logical, 1) == 0 { None } else { Some(transfer.alloc_data(ino, logical, 0)?) };
                    let cluster = m.sb.block_to_cluster(u64::from(logical));
                    let charge = if charged_clusters.insert(cluster) { m.sb.cluster_ratio } else { 0 };
                    m.map_unwritten_block_inner_with_charge(
                        ino, &mut inode_bytes, inode_byte_off, logical, inode.size, physical,
                        charge, charge != 0)?;
                    allocated.push(logical);
                }
                Ok(())
            })();
            if result.is_err() && !allocated.is_empty() {
                m.rollback_allocated_logical_blocks(ino, raw.size, &allocated)?;
            }
            result
        })
    }

    fn write_at_inner(&self, ino: u32, off: u64, data: &[u8], conversion: Option<&super::delalloc::Conversion<'_>>,
        crypt: Option<&fscrypt::Info>) -> Result<u64, MountError> {
        if data.is_empty() { return self.read_inode(ino).map(|inode| inode.i_blocks); }
        self.write_by_layout(ino, off, data, conversion, crypt).map_err(|error| error.finish(self, ino))
    }

    // Keep the decoded inode off the subsequent extent rollback stack.
    #[inline(never)]
    fn write_by_layout(&self, ino: u32, off: u64, data: &[u8], conversion: Option<&super::delalloc::Conversion<'_>>,
        crypt: Option<&fscrypt::Info>) -> Result<u64, mapped::WriteError> {
        let mut snapshot = self.read_inode(ino);
        let inode = snapshot.as_mut().map_err(|error| *error)?;
        let reread = inode.i_flags & (inode::EXT4_INLINE_DATA_FL | inode::EXT4_EXTENTS_FL) != inode::EXT4_EXTENTS_FL;
        self.write_inode_layout(ino, inode, off, data, conversion, crypt)?;
        if reread { Ok(self.read_inode(ino)?.i_blocks) } else { Ok(inode.i_blocks) }
    }

    /// Shared layout/claim/publication path for writes and aligned regular appends.
    /// # C: O(touched blocks + touched extent paths)
    pub(in crate::extent_rw) fn write_inode_layout(&self, ino: u32, inode: &mut inode::Inode,
        off: u64, data: &[u8], conversion: Option<&super::delalloc::Conversion<'_>>,
        crypt: Option<&fscrypt::Info>)
        -> Result<(), mapped::WriteError>
    {
        if super::super::mount::inline::write_inline_data_claimed(self, ino, inode, off, data, conversion)? {
            return Ok(());
        }
        if inode.i_flags & inode::EXT4_EXTENTS_FL == 0 {
            return self.write_legacy_at_inner(ino, off, data, None, conversion, crypt).map_err(Into::into);
        }
        self.write_extent_data(ino, inode, off, data, conversion, crypt)
    }
}
