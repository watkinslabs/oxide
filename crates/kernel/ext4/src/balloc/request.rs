use alloc::vec::Vec;
use crate::{gdt, Mount, MountError};
use super::{prealloc, reserve::ReserveFlags, scan};
#[cfg(not(target_os = "oxide-kernel"))]
use core::sync::atomic::Ordering;

/// Name which allocator refusal fired and the arithmetic behind it.
///
/// Every one of them becomes the same `NoSpace`, which page writeback hands a
/// writing process as an I/O error. On a volume with space free none of them
/// should be reachable, so each one that appears is a defect with its own
/// numbers -- and the reserve gate in particular refuses BEFORE any group is
/// scanned, using a cached free-block counter rather than the bitmaps.
/// # C: O(1)
#[cfg(any(feature = "debug-boot", feature = "debug-eio"))]
pub(crate) fn log_alloc_no_space(site: &'static [u8], want: u64, free: u64, reserved: u64) {
    klog::write_raw(b"[EXT4-NOSPACE] site=");
    klog::write_raw(site);
    klog::write_raw(b" want=");
    klog::write_dec_u64(want);
    klog::write_raw(b" free=");
    klog::write_dec_u64(free);
    klog::write_raw(b" reserved=");
    klog::write_dec_u64(reserved);
    klog::write_raw(b"\n");
}

impl Mount {
    /// Allocate a contiguous run of previously-free filesystem blocks.
    ///
    /// This is the small request-shaped part of Linux ext4's multiblock
    /// allocator.  A full-stripe request prefers a stripe-aligned run, then
    /// falls back to the first contiguous run when fragmentation makes the
    /// preferred placement unavailable.  The returned physical addresses are
    /// the blocks reserved by this call, in request order.
    /// # C: O(N_groups * block_size * count)
    pub(crate) fn alloc_blocks_flags(&self, hint: u32, count: u32, flags: ReserveFlags)
        -> Result<Vec<u64>, MountError>
    {
        self.alloc_blocks_for_inode_goal(None, hint, count, flags, None)
    }

    /// Allocate data blocks with Linux's per-inode stream goal. # C: O(N_groups * block_size * count)
    pub(crate) fn alloc_blocks_for_inode(&self, ino: Option<u32>, hint: u32, count: u32, flags: ReserveFlags)
        -> Result<Vec<u64>, MountError>
    {
        self.alloc_blocks_for_inode_goal(ino, hint, count, flags, None)
    }

    /// Allocate with the physical neighbour carried by the inode mapping
    /// owner. Linux's mballoc tries this goal in the selected group before
    /// entering the broader buddy/bitmap criteria; `None` preserves callers
    /// that have no physical locality fact.
    pub(crate) fn alloc_blocks_for_inode_goal(
        &self, ino: Option<u32>, hint: u32, count: u32, flags: ReserveFlags,
        goal_phys: Option<u64>,
    ) -> Result<Vec<u64>, MountError>
    {
        self.alloc_blocks_goal_sized(ino, hint, count, flags, goal_phys, false)
    }

    /// Allocate up to `count` blocks, accepting a shorter run.
    ///
    /// Opt-in, and only for a caller that maps what it gets and comes back for
    /// the rest. Most callers need the exact count and check the length they
    /// were handed: the extent-tree split asks for its two metadata blocks as
    /// one request and treats anything shorter as out of space, so making the
    /// short grant the default for everyone turned a data-allocation refusal
    /// into a metadata one and fixed nothing.
    /// # C: as `alloc_blocks_for_inode_goal`, plus one best-effort group pass
    pub(crate) fn alloc_data_blocks_best_effort(
        &self, ino: Option<u32>, hint: u32, count: u32, flags: ReserveFlags,
        goal_phys: Option<u64>,
    ) -> Result<Vec<u64>, MountError>
    {
        self.alloc_blocks_goal_sized(ino, hint, count, flags, goal_phys, true)
    }

    fn alloc_blocks_goal_sized(
        &self, ino: Option<u32>, hint: u32, count: u32, flags: ReserveFlags,
        goal_phys: Option<u64>, best_effort: bool,
    ) -> Result<Vec<u64>, MountError>
    {
        if count == 0 { return Ok(Vec::new()); }
        #[cfg(not(target_os = "oxide-kernel"))]
        if self.faults.next_alloc_block.swap(false, Ordering::AcqRel) { return Err(MountError::BlockIo); }
        #[cfg(not(target_os = "oxide-kernel"))]
        {
            let left = self.faults.alloc_block_after.load(Ordering::Acquire);
            if left != 0 {
                // A test fault counts allocation attempts, not bitmap writes.
                // A multiblock request is atomic, so a fault within its span
                // rejects the request before reserving any of its blocks.
                if left <= count {
                    self.faults.alloc_block_after.store(0, Ordering::Release);
                    return Err(MountError::BlockIo);
                }
                self.faults.alloc_block_after.fetch_sub(count, Ordering::AcqRel);
            }
        }
        let optimize = self.optimize_scan();
        let _claim = self.claim_physical(count, flags)?;
        self.run_journaled(|m| {
            let groups = m.sb.group_count();
            if groups == 0 { return Err(MountError::NoSpace); }
            let mut retries = 0u8;
            loop {
                let freest = if optimize { m.freest_group(groups) } else { None };
                let stream = ino.and_then(|ino| m.stream_goal_group(ino, groups));
                let preferred = if optimize {
                    m.group_for_request(groups, count, hint, !flags.use_reserved)
                } else { None };
                let start = stream.or(preferred).unwrap_or_else(|| scan::scan_start(hint, groups, optimize, freest));
                let mut tried = alloc::collections::BTreeSet::new();
                if optimize {
                    let mut candidates = {
                        let s = m.state.lock();
                        scan::indexed_candidates(&s.group_free_order_index,
                            &s.group_avg_fragment_index, groups, count, hint, !flags.use_reserved)
                    };
                    if let Some(goal_group) = goal_phys.map(|phys| m.group_of_block(phys)) {
                        candidates.retain(|&group| group != goal_group);
                        candidates.insert(0, goal_group);
                    }
                    for group in candidates {
                        tried.insert(group);
                        if let Some(run) = m.try_alloc_run_in_group(group, count, goal_phys)? {
                            if let Some(ino) = ino { m.record_stream_goal(ino, group, groups); }
                            return Ok(run);
                        }
                    }
                }
                for off in 0..groups {
                    let group = (start + off) % groups;
                    if tried.contains(&group) { continue; }
                    if let Some(run) = m.try_alloc_run_in_group(group, count, goal_phys)? {
                        if let Some(ino) = ino { m.record_stream_goal(ino, group, groups); }
                        return Ok(run);
                    }
                }
                // Linux discards reclaimable locality PAs after a failed
                // mballoc scan and retries only when blocks were freed.
                if retries == 3 || !m.has_prealloc() {
                    #[cfg(any(feature = "debug-boot", feature = "debug-eio"))]
                    log_alloc_no_space(b"run-scan-exhausted", u64::from(count), m.state_free_blocks(), m.sb.r_blocks_count);
                    if let Some(run) = if best_effort { m.alloc_best_effort_run(count)? } else { None } {
                        if let Some(ino) = ino { m.record_stream_goal(ino, m.group_of_block(run[0]), groups); }
                        return Ok(run);
                    }
                    return Err(MountError::NoSpace);
                }
                let mut freed = m.discard_group_preallocations(count)?;
                if freed == 0 {
                    freed = m.discard_inode_preallocations(count)?;
                    if freed == 0 {
                        if let Some(run) = if best_effort { m.alloc_best_effort_run(count)? } else { None } {
                            if let Some(ino) = ino { m.record_stream_goal(ino, m.group_of_block(run[0]), groups); }
                            return Ok(run);
                        }
                        return Err(MountError::NoSpace);
                    }
                }
                retries += 1;

            }
        })
    }

    fn stream_goal_group(&self, ino: u32, groups: u32) -> Option<u32> {
        if groups == 0 { return None; }
        let slot = stream_goal_slot(ino, groups);
        self.state.lock().stream_last_groups.get(&slot).copied()
    }

    fn record_stream_goal(&self, ino: u32, group: u32, groups: u32) {
        self.state.lock().stream_last_groups.insert(stream_goal_slot(ino, groups), group);
    }

    /// Allocate one previously-free filesystem block for file data. Wraps in a
    /// journal scope so bitmap + GDT + SB counter writes commit
    /// atomically.
    /// # C: O(N_groups * block_size) worst-case
    pub fn alloc_block(&self, hint: u32) -> Result<u64, MountError> {
        self.alloc_block_flags(hint, ReserveFlags::DATA)
    }

    /// Allocate one block for metadata whose caller is already past the point
    /// of no return. An extent tree part-way through a rewrite cannot answer
    /// ENOSPC and leave a half-built tree behind, so its nodes come out of the
    /// reserve when nothing else is left.
    /// # C: same as [`Mount::alloc_block`]
    pub fn alloc_block_nofail(&self, hint: u32) -> Result<u64, MountError> {
        self.alloc_block_flags(hint, ReserveFlags::METADATA_NOFAIL)
    }

    /// The claim a data allocation for inode `ino` has on the reserve. A quota
    /// file's own blocks come out of it: quota accounting is what records that
    /// the disk filled up, so it cannot be the first thing a full filesystem
    /// stops being able to write.
    /// # C: O(1)
    pub(crate) fn data_reserve_flags(&self, ino: u32) -> ReserveFlags {
        let visible = self.quota_sb.lock().upgrade()
            .map(|sb| crate::quota::is_active_quota_file(&sb, ino))
            .unwrap_or(false);
        if self.sb.is_quota_inode(ino) || visible {
            ReserveFlags::QUOTA_FILE
        } else {
            ReserveFlags::DATA
        }
    }

    /// Allocate one previously-free filesystem block, stating what claim the
    /// allocation has on the superblock's reserved blocks.
    /// # C: O(N_groups * block_size) worst-case
    pub fn alloc_block_flags(&self, hint: u32, flags: ReserveFlags) -> Result<u64, MountError> {
        #[cfg(not(target_os = "oxide-kernel"))]
        if self.faults.next_alloc_block.swap(false, Ordering::AcqRel) { return Err(MountError::BlockIo); }
        #[cfg(not(target_os = "oxide-kernel"))]
        {
            let left = self.faults.alloc_block_after.load(Ordering::Acquire);
            if left != 0 && self.faults.alloc_block_after.fetch_sub(1, Ordering::AcqRel) == 1 {
                return Err(MountError::BlockIo);
            }
        }
        let optimize = self.optimize_scan();
        // Who is asking, and what claim their allocation has on the reserve.
        // Read before the journal scope: the credentials belong to the caller,
        // not to whichever context happens to drain the transaction.
        let _claim = self.claim_physical(1, flags)?;
        self.run_journaled(|m| {
            let groups = m.sb.group_count();
            if groups == 0 { return Err(MountError::NoSpace); }
            // The reserve gate, before any group is scanned: a caller with no
            // claim on the reserved blocks is out of space while they are all
            // that is left, exactly as if the bitmaps were full.
            let freest = if optimize { m.freest_group(groups) } else { None };
            let preferred = if optimize {
                m.group_for_request(groups, 1, hint, !flags.use_reserved)
            } else { None };
            let start = preferred.unwrap_or_else(|| scan::scan_start(hint, groups, optimize, freest));
            let mut tried = alloc::collections::BTreeSet::new();
            if optimize {
                let candidates = {
                    let s = self.state.lock();
                    scan::indexed_candidates(&s.group_free_order_index,
                        &s.group_avg_fragment_index, groups, 1, hint, !flags.use_reserved)
                };
                for group in candidates {
                    tried.insert(group);
                    if let Some(blk) = m.try_alloc_in_group(group)? { return Ok(blk); }
                }
            }
            for off in 0..groups {
                let g = (start + off) % groups;
                if tried.contains(&g) { continue; }
                if let Some(blk) = m.try_alloc_in_group(g)? {
                    return Ok(blk);
                }
            }
            #[cfg(any(feature = "debug-boot", feature = "debug-eio"))]
            log_alloc_no_space(b"single-scan-exhausted", 1, m.state_free_blocks(), m.sb.r_blocks_count);
            Err(MountError::NoSpace)
        })
    }

    /// Whether this mount scans block groups in free-space order. The mount
    /// option decides it; a mount that named none gets the answer its own size
    /// implies. # C: O(1)
    fn optimize_scan(&self) -> bool {
        self.behaviour().mb_optimize_scan
            .unwrap_or_else(|| scan::optimize_scan_default(self.sb.group_count()))
    }

    /// The group with the most free blocks, from the cached group descriptors.
    ///
    /// Read straight off the counters the allocator already maintains rather
    /// than from a second index of its own: an index would be a parallel copy
    /// of this same truth, free to disagree with it after any allocation.
    /// # C: O(N_groups)
    fn freest_group(&self, groups: u32) -> Option<(u32, u64)> {
        // The optimized mballoc path maintains this order index as bitmap
        // ownership changes. Consult it first, matching Linux's xarray scan;
        // rebuilding a ranking from every descriptor here made each
        // allocation O(N_groups) even after the mount had loaded summaries.
        if let Some(best) = {
            let s = self.state.lock();
            scan::indexed_freest_group(&s.group_free_order_index, groups)
        } {
            return Some(best);
        }
        // Before the first bitmap summary is published, retain the descriptor
        // fallback so optimized scan still has a useful start group.
        let gdt = self.read_gdt_bytes().ok()?;
        let s = self.state.lock();
        let mut best: Option<(u32, u64)> = None;
        for g in 0..groups {
            let Ok(d) = gdt::parse_descriptor(&gdt, g, &self.sb) else { continue };
            let free = d.free_blocks_count as u64;
            let score = s.group_free_order.get(&g).copied()
                .map(|order| 1u64 << u32::from(order)).unwrap_or(free);
            if best.is_none_or(|(_, b)| score > b) { best = Some((g, score)); }
        }
        best
    }

    /// Linux's CR_GOAL_LEN_FAST starts with groups whose average free
    /// fragment can satisfy the request, then falls back to the normal scan.
    /// Unknown groups are deliberately omitted until their bitmap is loaded;
    /// the descriptor count remains the fallback authority.
    fn group_for_request(&self, groups: u32, count: u32, hint: u32, best_avail: bool) -> Option<u32> {
        if count == 0 { return None; }
        if count.is_power_of_two() && count > 1 {
            let wanted = count.ilog2() as u8;
            let s = self.state.lock();
            for (_, candidates) in s.group_free_order_index.range(wanted..) {
                if let Some(group) = candidates.range(hint..groups).next()
                    .or_else(|| candidates.iter().next()) {
                    return Some(*group);
                }
            }
            // The power-of-two buddy criterion has no candidate. Linux then
            // enters CR_BEST_AVAIL_LEN for regular data and progressively
            // lowers the fragment-size goal by at most three orders before
            // falling through to the ordinary scan. Keep `count` unchanged:
            // this chooses a scan candidate, never a short allocation.
        }
        let s = self.state.lock();
        let mut goals = alloc::vec::Vec::new();
        goals.push(count);
        if best_avail {
            for trim in 1..=3 {
                if let Some(goal) = scan::best_available_goal_len(count, trim) {
                    if !goals.contains(&goal) { goals.push(goal); }
                }
            }
        }
        for goal in goals {
            let wanted = scan::fragment_order_for_len(goal);
            for (_, candidates) in s.group_avg_fragment_index.range(wanted..) {
                if let Some(group) = candidates.range(hint..groups).next()
                    .or_else(|| candidates.iter().next()) {
                    return Some(*group);
                }
            }
        }
        None
    }

    /// Last resort before reporting the volume full: hand back the longest run
    /// the filesystem can still offer, shorter than asked for.
    ///
    /// Every ordinary scan wants one run of the whole request. When the free
    /// space is merely fragmented none exists, and refusing the write reports
    /// ENOSPC on a volume with gigabytes free -- which page writeback delivers
    /// to the writing process as an I/O error. The reference keeps the biggest
    /// extent it saw and uses that.
    ///
    /// Groups are tried richest-first so the grant is as long as the volume can
    /// make it: taking a short run from a nearly full group when a long one is
    /// available elsewhere is what shatters a file into minimum-sized extents,
    /// and the deeper extent tree then costs more than the allocation saved.
    /// # C: O(N_groups) descriptor reads + one group scan
    fn alloc_best_effort_run(&self, count: u32) -> Result<Option<Vec<u64>>, MountError> {
        if count == 0 { return Ok(None); }
        let groups = self.sb.group_count();
        let gdt_bytes = self.read_gdt_bytes()?;
        let mut ranked: Vec<(u32, u32)> = Vec::new();
        for group in 0..groups {
            let gd = gdt::parse_descriptor(&gdt_bytes, group, &self.sb)?;
            let free = u32::from(gd.free_blocks_count);
            if free != 0 { ranked.push((free, group)); }
        }
        ranked.sort_unstable_by(|a, b| b.0.cmp(&a.0));
        for (_, group) in ranked {
            if let Some(run) = self.try_alloc_run_in_group_sized(group, count, None, true)? {
                return Ok(Some(run));
            }
        }
        Ok(None)
    }
}

fn stream_goal_slot(ino: u32, groups: u32) -> u32 {
    let slots = prealloc::locality_cpu_count().min(groups.div_ceil(4)).max(1);
    stream_goal_slot_with_slots(ino, slots)
}

pub(super) fn stream_goal_slot_with_slots(ino: u32, slots: u32) -> u32 {
    ino % slots.max(1)
}
