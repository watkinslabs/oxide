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
    /// Allocate up to `count` contiguous previously-free filesystem blocks.
    ///
    /// This is the small request-shaped part of Linux ext4's multiblock
    /// allocator.  A full-stripe request prefers a stripe-aligned run, then
    /// falls back to the first contiguous run when fragmentation makes the
    /// preferred placement unavailable. If no full run exists, it returns the
    /// largest available shorter run; only finding no block is ENOSPC. The
    /// caller owns the actual returned length, matching ext4 mballoc's single
    /// allocation-result contract.
    /// # C: O(N_groups * block_size * count)
    pub(crate) fn alloc_blocks_flags(&self, hint: u32, count: u32, flags: ReserveFlags)
        -> Result<Vec<u64>, MountError>
    {
        self.alloc_blocks_for_inode_goal(None, hint, count, flags, None, None)
    }

    /// Allocate with the physical neighbour carried by the inode mapping
    /// owner. Linux's mballoc tries this goal in the selected group before
    /// entering the broader buddy/bitmap criteria; `None` preserves callers
    /// that have no physical locality fact.
    pub(crate) fn alloc_blocks_for_inode_goal(
        &self, ino: Option<u32>, hint: u32, count: u32, flags: ReserveFlags,
        goal_phys: Option<u64>, logical_start: Option<u32>,
    ) -> Result<Vec<u64>, MountError>
    {
        self.alloc_blocks_goal_reserved(ino, hint, count, flags, goal_phys, logical_start, None)
    }

    /// Publish only requested blocks while reserving a normalized buddy range.
    /// # C: one existing allocator scan
    pub(crate) fn alloc_data_with_prealloc(&self, ino: Option<u32>, hint: u32, count: u32,
        flags: ReserveFlags, goal: Option<u64>, pa: prealloc::PreallocRequest) -> Result<Vec<u64>, MountError>
    {
        let logical_start = pa.logical.checked_sub(pa.offset).ok_or(MountError::BadBlock)?;
        self.alloc_blocks_goal_reserved(ino, hint, count, flags, goal, Some(logical_start), Some(pa))
    }

    fn alloc_blocks_goal_reserved(
        &self, ino: Option<u32>, hint: u32, count: u32, flags: ReserveFlags,
        goal_phys: Option<u64>, logical_start: Option<u32>, pa: Option<prealloc::PreallocRequest>,
    ) -> Result<Vec<u64>, MountError>
    {
        if count == 0 { return Ok(Vec::new()); }
        let requested = pa.map_or(count, |request| request.requested.min(count));
        let cluster_offset = logical_start.map_or(0, |logical| self.sb.block_cluster_offset(u64::from(logical)));
        let requested_clusters = self.sb.request_clusters(cluster_offset, requested)
            .ok_or(MountError::BadBlock)?;
        let claimed_blocks = requested_clusters.checked_mul(self.sb.cluster_ratio)
            .ok_or(MountError::BadBlock)?;
        self.record_mb_request();
        #[cfg(not(target_os = "oxide-kernel"))]
        if self.faults.next_alloc_block.swap(false, Ordering::AcqRel) { return Err(MountError::BlockIo); }
        #[cfg(not(target_os = "oxide-kernel"))]
        {
            let left = self.faults.alloc_block_after.load(Ordering::Acquire);
            if left != 0 {
                // A test fault counts allocation attempts, not bitmap writes.
                // A multiblock request is atomic, so a fault within its span
                // rejects the request before reserving any of its blocks.
                if left <= requested {
                    self.faults.alloc_block_after.store(0, Ordering::Release);
                    return Err(MountError::BlockIo);
                }
                self.faults.alloc_block_after.fetch_sub(requested, Ordering::AcqRel);
            }
        }
        let optimize = self.optimize_scan();
        let credits = self.allocation_credits(1)?;
        let total_blocks = self.blocks_count();
        let groups = if self.sb.blocks_per_group == 0 { 0 } else {
            total_blocks.saturating_sub(u64::from(self.sb.first_data_block))
                .div_ceil(u64::from(self.sb.blocks_per_group)) as u32
        };
        self.run_journaled(credits, |m| {
            let _claim = m.claim_physical(claimed_blocks, flags)?;
            if groups == 0 { return Err(MountError::NoSpace); }
            let mut retries = 0u8;
            loop {
                let freest = if optimize { m.freest_group(groups) } else { None };
                let stream = ino.and_then(|ino| m.stream_goal_group(ino, groups));
                let preferred = if optimize {
                    m.group_for_request(groups, requested_clusters, hint, !flags.use_reserved)
                } else { None };
                let start = stream.or(preferred).unwrap_or_else(|| scan::scan_start(hint, groups, optimize, freest));
                if optimize {
                    let start = goal_phys.map(|phys| m.group_of_block(phys)).unwrap_or(start);
                    m.prefetch_allocator_bitmaps(start)?;
                    for group in m.optimized_group_order_for_request(
                        groups, requested_clusters, start, !flags.use_reserved) {
                        if let Some(run) = m.try_alloc_run_in_group_reserved(
                            group, count, goal_phys, logical_start, false, pa, optimize, total_blocks)? {
                            if run.len() >= requested as usize { m.record_mb_success(); }
                            if let Some(ino) = ino { m.record_stream_goal(ino, group, groups); }
                            return Ok(run);
                        }
                    }
                } else {
                    for off in 0..groups {
                        let group = (start + off) % groups;
                        if let Some(run) = m.try_alloc_run_in_group_reserved(
                            group, count, goal_phys, logical_start, false, pa, optimize, total_blocks)? {
                            if run.len() >= requested as usize { m.record_mb_success(); }
                            if let Some(ino) = ino { m.record_stream_goal(ino, group, groups); }
                            return Ok(run);
                        }
                    }
                }
                // Linux discards reclaimable locality PAs after a failed
                // mballoc scan and retries only when blocks were freed.
                if !m.should_retry_allocation(retries) || !m.has_prealloc() {
                    #[cfg(any(feature = "debug-boot", feature = "debug-eio"))]
                    log_alloc_no_space(b"run-scan-exhausted", u64::from(count), m.state_free_blocks(), m.live_reserved_blocks());
                    if let Some(run) = m.alloc_best_effort_run(count, logical_start, pa, total_blocks)? {
                        if run.len() >= requested as usize { m.record_mb_success(); }
                        if let Some(ino) = ino { m.record_stream_goal(ino, m.group_of_block(run[0]), groups); }
                        return Ok(run);
                    }
                    return Err(MountError::NoSpace);
                }
                let mut freed = m.discard_group_preallocations(count)?;
                if freed == 0 {
                    freed = m.discard_inode_preallocations(count)?;
                    if freed == 0 {
                        if let Some(run) = m.alloc_best_effort_run(
                            count, logical_start, pa, total_blocks)? {
                            if run.len() >= requested as usize { m.record_mb_success(); }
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
        self.alloc_blocks_flags(hint, 1, flags)?
            .into_iter().next().ok_or(MountError::NoSpace)
    }

    /// Allocate one extent-backed data block with its logical cluster offset.
    /// Metadata and legacy-indirect callers intentionally use
    /// `alloc_block_flags`; BIGALLOC requires extents and therefore reaches
    /// this path for file data. # C: same as [`Mount::alloc_block_flags`]
    pub(crate) fn alloc_extent_data_block_flags(
        &self, ino: u32, logical: u32, hint: u32, flags: ReserveFlags,
    ) -> Result<u64, MountError> {
        self.alloc_blocks_for_inode_goal(
            Some(ino), hint, 1, flags, None, Some(logical))?
            .into_iter().next().ok_or(MountError::NoSpace)
    }

    /// Whether this mount scans block groups in free-space order. The mount
    /// option decides it; a mount that named none gets the answer its own size
    /// implies. # C: O(1)
    pub(super) fn optimize_scan(&self) -> bool {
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
            let free = d.free_clusters_count as u64;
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
    pub(crate) fn group_for_request(&self, groups: u32, count: u32, hint: u32,
        best_avail: bool) -> Option<u32> {
        if count == 0 { return None; }
        if scan::order2_eligible(count, self.mb_order2_req()) {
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
        for goal in scan::best_available_goals(
            count, best_avail, self.mb_best_avail_max_trim_order()) {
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

    /// Return indexed allocation candidates under this mount's live buddy threshold. # C: O(N)
    pub(crate) fn indexed_candidates_for_request(&self, groups: u32, count: u32, hint: u32,
        best_avail: bool) -> Vec<u32>
    {
        let s = self.state.lock();
        scan::indexed_candidates(&s.group_free_order_index, &s.group_avg_fragment_index,
            groups, count, hint, best_avail, self.mb_order2_req(),
            self.mb_best_avail_max_trim_order())
    }

    /// Complete optimized group walk under this mount's live locality prefix. # C: O(N)
    pub(crate) fn optimized_group_order_for_request(&self, groups: u32, count: u32,
        start: u32, best_avail: bool) -> Vec<u32> {
        let linear = self.mb_max_linear_groups().min(groups);
        let indexed_start = if groups == 0 { 0 } else { (start + linear) % groups };
        let indexed = self.indexed_candidates_for_request(groups, count, indexed_start, best_avail);
        scan::optimized_group_order(groups, start, linear, &indexed)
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
    fn alloc_best_effort_run(&self, count: u32, logical_start: Option<u32>,
        pa: Option<prealloc::PreallocRequest>, total_blocks: u64) -> Result<Option<Vec<u64>>, MountError> {
        if count == 0 { return Ok(None); }
        let groups = self.sb.group_count();
        let gdt_bytes = self.read_gdt_bytes()?;
        let mut ranked: Vec<(u32, u32)> = Vec::new();
        for group in 0..groups {
            let gd = gdt::parse_descriptor(&gdt_bytes, group, &self.sb)?;
            let free = gd.free_clusters_count;
            if free != 0 { ranked.push((free, group)); }
        }
        ranked.sort_unstable_by(|a, b| b.0.cmp(&a.0));
        for (_, group) in ranked {
            if let Some(run) = self.try_alloc_run_in_group_reserved(
                group, count, None, logical_start, true, pa, self.optimize_scan(), total_blocks)? {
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
