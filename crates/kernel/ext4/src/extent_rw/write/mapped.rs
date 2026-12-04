// Mapped write planning and rollback share the caller's decoded inode snapshot.
use alloc::vec;
use alloc::vec::Vec;
use super::{ReservedRun, reserve_hole_runs, restore_group_reservations, take_reserved, consume_inode_reservation};
use crate::inode;
use crate::mount::{Mount, MountError};

pub(in crate::extent_rw) enum WriteError {
    Direct(MountError),
    Undo { cause: MountError, old_size: u64, allocated: Vec<u32>, reserved: Vec<ReservedRun>,
           unused_from: Vec<usize> },
}

impl From<MountError> for WriteError {
    fn from(error: MountError) -> Self { Self::Direct(error) }
}

impl WriteError {
    /// Release mappings and reservations inside the caller's transaction after
    /// the planner's inode and per-block state leave the stack.
    /// # C: O(allocated blocks + reserved blocks) mapping and bitmap updates
    #[cold]
    #[inline(never)]
    pub(in crate::extent_rw) fn finish(self, mount: &Mount, ino: u32) -> MountError {
        let (cause, old_size, allocated, reserved, unused_from) = match self {
            Self::Direct(error) => return error,
            Self::Undo { cause, old_size, allocated, reserved, unused_from } =>
                (cause, old_size, allocated, reserved, unused_from),
        };
        let mut cleanup_error = mount.rollback_allocated_logical_blocks(ino, old_size, &allocated).err();
        restore_group_reservations(mount, &reserved);
        let mut unpublished = Vec::new();
        for (run, used) in reserved.iter().zip(unused_from) {
            if run.from_inode_pa || run.from_group_pa || run.implied_cluster { continue; }
            unpublished.extend_from_slice(&run.blocks[used..]);
        }
        if let Err(error) = mount.free_unpublished_blocks(&unpublished) {
            cleanup_error.get_or_insert(error);
        }
        cleanup_error.unwrap_or(cause)
    }
}

impl Mount {
    // The temporary decoded inode is only needed when its mapping changes.
    // Keep that storage off the write planner's allocation and I/O paths.
    #[inline(never)]
    fn refresh_write_inode(&self, ino: u32, inode: &mut inode::Inode, raw: Option<&[u8]>)
        -> Result<(), MountError>
    {
        *inode = match raw {
            Some(bytes) => self.parse_inode(bytes)?,
            None => self.read_inode(ino)?,
        };
        Ok(())
    }

    // Keep the extent allocation plan off inline-conversion and legacy-write stacks.
    #[inline(never)]
    pub(super) fn write_extent_data(&self, ino: u32, inode: &mut inode::Inode, off: u64,
        data: &[u8], conversion: Option<&crate::extent_rw::delalloc::Conversion>,
        crypt: Option<&fscrypt::Info>) -> Result<(), WriteError>
    {
        let bs = self.sb.block_size as u64;
        let bs_us = bs as usize;
        let cur_size = inode.size;
        let end = off + data.len() as u64;
        let new_size = conversion.map_or(core::cmp::max(cur_size, end), |c| c.visible_size(cur_size));
        let cur_blocks = (cur_size + bs - 1) / bs;
        let new_blocks = (new_size + bs - 1) / bs;
        // NO eager zero-extend: the gap between the old EOF and the write offset
        // is left as a HOLE (Linux sparse-file semantics — reads serve zeros via
        // read_file_block). The old code appended a zero block for EVERY block in
        // `cur_blocks..new_blocks`, so a write landing far past EOF (e.g.
        // out-of-order page-cache writeback) allocated + zero-wrote the whole
        // span — the O(file-size) writeback stall the `[WAEXT]` probe hunted.
        let _ = (cur_blocks, new_blocks);
        // DIAG (debug-wakelat): flag a write landing far past the current EOF.
        #[cfg(feature = "debug-wakelat")]
        {
            use core::sync::atomic::{AtomicU64, Ordering};
            static WA: AtomicU64 = AtomicU64::new(0);
            let span = new_blocks.saturating_sub(cur_blocks);
            let k = WA.fetch_add(1, Ordering::Relaxed);
            if span > 4 || (new_size >> 24) != (cur_size >> 24) || k < 8 {
                klog::write_raw(b"[WAEXT ino="); klog::write_dec_u64(ino as u64);
                klog::write_raw(b" off="); klog::write_hex_u64(off);
                klog::write_raw(b" cursz="); klog::write_dec_u64(cur_size);
                klog::write_raw(b" newsz="); klog::write_dec_u64(new_size);
                klog::write_raw(b" span="); klog::write_dec_u64(span);
                klog::write_raw(b"]\n");
            }
        }
        // RMW / map each touched block; blocks in the gap are never mapped.
        // Each block's assembled bytes + its physical block are collected into
        // `pending`, then written in COALESCED runs (contiguous physical blocks
        // in ONE device request, up to a device-request cap). Under the
        // single-inflight virtio-blk driver a fresh large file (systemd-hwdb's
        // 13.5MB) was ~3456 serialised 4KB writes; the allocator hands out
        // contiguous blocks (find_first_clear), so coalescing collapses them to
        // ~1 request per 128KB. Data blocks are written direct-to-target
        // (data=ordered), so deferring + coalescing the writes is correct: they
        // all land before the batch commit persists the (already-WRITTEN)
        // extents. Partial-block edges keep the per-block RMW.
        let first_lb = (off / bs) as u32;
        let last_lb64 = (end - 1) / bs;
        if last_lb64 > u32::MAX as u64 {
            return Err(MountError::Inode(inode::InodeError::BadLen).into());
        }
        let last_lb = last_lb64 as u32;
        // (phys_block, assembled block bytes) in logical order.
        let mut pending: alloc::vec::Vec<(u64, u32, alloc::vec::Vec<u8>)> = alloc::vec::Vec::new();
        let mut allocated = alloc::vec::Vec::new();
        // `inode` is the live snapshot read at the top of this operation.  It
        // is still the authoritative extent tree here; no metadata mutation
        // occurs before the reservation plan is built.  Re-reading the same
        // inode added one serialized metadata lookup to every writeback
        // cluster and kept the caller's inode lock held across it.
        // The write path also serves legacy indirect inodes.  Linux resolves
        // their mapping through ext4_ind_map_blocks; do not parse the legacy
        // i_block pointer array as an extent root here.  The collected runs
        // are only the reservation snapshot, while the per-block resolver
        // below remains the authoritative mapping owner.
        let initial_extents = self.collect_inode_phys_extents(inode)?;
        // A write that starts beyond the current EOF is a sparse write, not a
        // stream allocation. Linux leaves that gap unallocated; inode PA is
        // eligible only when the request reaches the current file tail.
        // Linux data PAs belong to regular-file allocation contexts. Directory
        // block writes use ordinary metadata allocation and must never seed a
        // data PA that a later file could consume.
        let allow_prealloc = inode.is_reg() && u64::from(first_lb) <= cur_blocks;
        let mut reserved = reserve_hole_runs(
            self, first_lb, last_lb, &initial_extents, ino, cur_size, allow_prealloc, conversion
        )?;
        let mut reserved_at = vec![0usize; reserved.len()];
        // Keep the inode/extent snapshot in-core for the common mapped-block
        // path. Linux writeback carries one inode context through the extent
        // walk; rereading the inode-table block for every logical block turns
        // a clustered writeback BIO into serialized metadata I/O. Refresh it
        // only after an operation that actually changes the extent state.
        let write = (|| -> Result<(), MountError> {
            let mut written = 0usize;
            for lb in first_lb..=last_lb {
                // An UNWRITTEN (fallocate-preallocated) extent must be converted to a
                // written extent before write_file_block (else it rejects with
                // NotFound). No-op for a written extent or a hole.
                let converted = self.convert_unwritten_at_cached(ino, lb, inode)?;
                if converted { self.refresh_write_inode(ino, inode, None)?; }
                let blk_start_byte = (lb as u64) * bs;
                let in_blk_off = if blk_start_byte >= off { 0usize }
                                 else { (off - blk_start_byte) as usize };
                let blk_end_byte = blk_start_byte + bs;
                let copy_end_in_blk = if end >= blk_end_byte { bs_us }
                                      else { (end - blk_start_byte) as usize };
                let copy_len = copy_end_in_blk - in_blk_off;
                let full_block = in_blk_off == 0 && copy_len == bs_us;
                // Resolve once and retain the physical result.  The old path
                // walked the same extent tree again after assembling the block,
                // and worse, collapsed every lookup error into "hole".  A real
                // corrupt-tree/I/O error must not turn into a fresh allocation.
                let mapped_phys = match self.resolve_pblock(inode, lb) {
                    Ok(phys) => Some(phys),
                    Err(MountError::NotFound) => None,
                    Err(error) => return Err(error),
                };
                // Base contents: the existing block if mapped, else zeros (a hole /
                // partial-block write starts from zeros — Linux sparse semantics).
                // A full-block write fully specifies the block, so skip the read.
                let mut blk = if full_block {
                    alloc::vec![0u8; bs_us]
                } else if mapped_phys.is_some() {
                    self.read_file_block_crypt(inode, lb, crypt)?
                } else {
                    alloc::vec![0u8; bs_us]
                };
                if blk.len() < bs_us { blk.resize(bs_us, 0); }
                blk[in_blk_off..in_blk_off + copy_len]
                    .copy_from_slice(&data[written .. written + copy_len]);
                let phys = if let Some(mapped_phys) = mapped_phys {
                    mapped_phys
                } else {
                    // Allocate + map THIS logical block as a WRITTEN extent (leaving
                    // the gap holes) WITHOUT writing the data now — deferred to the
                    // coalesced flush below. `extent_vec_contains` guards a re-map.
                    let vis = conversion.map_or(core::cmp::max(inode.size, blk_end_byte),
                        |c| c.visible_size(inode.size));
                    let (mut ib, ioff) = self.read_inode_bytes(ino)?;
                    let mut physical = take_reserved(&reserved, &mut reserved_at, lb);
                    let charge_blocks = physical.map_or(self.sb.cluster_ratio,
                        |(_, _, _, _, _, charge, _)| charge);
                    let mut cleanup_cluster = physical.is_none_or(
                        |(_, _, _, _, _, _, cleanup)| cleanup);
                    let mut pa_phys = physical.and_then(
                        |(block, from_inode_pa, from_group_pa, _, group_cpu, _, _)|
                        (from_inode_pa || from_group_pa)
                            .then_some((block, from_inode_pa, from_group_pa, group_cpu)));
                    if let Some((block, _, _, _)) = pa_phys {
                        let mut flags = self.data_reserve_flags(ino);
                        flags.delayed = conversion.map_or(0, |c| c.credit(lb, 1));
                        match self.claim_prealloc_block_with_flags(block, flags) {
                            Ok(true) => {
                                if let Some(c) = conversion { c.planned(lb, 1); }
                                if pa_phys.is_some_and(|(_, inode_pa, _, _)| inode_pa) {
                                    consume_inode_reservation(&mut reserved, lb, block);
                                }
                                cleanup_cluster = true;
                            }
                            // The reservation is stale -- the bitmap already owns
                            // this block. Using it anyway would hand one block to
                            // two files, so drop the reservation and let the
                            // ordinary allocator serve this logical block.
                            Ok(false) => {
                                if let Some((block, inode_pa, group_pa, cpu)) = pa_phys {
                                    if inode_pa { consume_inode_reservation(&mut reserved, lb, block); }
                                    if group_pa { self.consume_group_prealloc_on_cpu(
                                        cpu.unwrap_or_else(crate::balloc::prealloc::locality_cpu), self.group_of_block(block), block); }
                                }
                                physical = None; pa_phys = None;
                            }
                            Err(e) => {
                                return Err(e);
                            }
                        }
                    }
                    self.alloc_written_block_defer_with_charge(
                        ino, &mut ib, ioff, lb, vis,
                        physical.map(|(block, _, _, _, _, _, _)| block), charge_blocks,
                        cleanup_cluster)?;
                    // A claimed inode-PA block has already left advisory
                    // ownership, allowing pressure to reclaim the unused tail
                    // while extent metadata is allocated. Group reservations
                    // retain their rollback owner through publication.
                    if let Some((block, _, group_pa, cpu)) = pa_phys {
                        if group_pa { self.consume_group_prealloc_on_cpu(
                            cpu.unwrap_or_else(crate::balloc::prealloc::locality_cpu), self.group_of_block(block), block); }
                    }
                    // The inserter updates `ib` through the same journal-visible
                    // inode image it publishes. Re-parse that image directly;
                    // rereading the inode table here duplicated one metadata read
                    // for every newly mapped block in a clustered writeback.
                    allocated.push(lb);
                    self.refresh_write_inode(ino, inode, Some(&ib))?;
                    self.resolve_pblock(inode, lb)?
                };
                pending.push((phys, lb, blk));
                written += copy_len;
            }
            self.flush_pending_data_writes(inode, pending, crypt)?;
            self.set_inode_size(ino, new_size)
        })();
        if let Err(cause) = write {
            return Err(WriteError::Undo { cause, old_size: cur_size,
                allocated, reserved, unused_from: reserved_at });
        }
        Ok(())
    }
}
