use alloc::vec::Vec;
use crate::{gdt, Mount, MountError};
use super::{FreeCount, group_first_block, init_block_bitmap_for_group};
use super::runs::{find_contiguous_run, find_goal_run, find_longest_run};

impl Mount {
    /// Scan one allocation bitmap under this mount's live extent limits. # C: O(bitmap bits)
    pub(crate) fn find_contiguous_run_for_allocation(&self, bitmap: &[u8], max_bits: u32,
        count: u32, first_phys: u64, stripe: Option<u32>) -> Option<u32>
    {
        find_contiguous_run(bitmap, max_bits, count, first_phys, stripe,
            self.mb_min_to_scan(), self.mb_max_to_scan())
    }

    /// A normalized grant publishes its complete allocation once. The PA owns
    /// unused allocated blocks until an extent consumes or reclaim frees them.
    /// # C: O(blocks in group + grant)
    pub(super) fn try_alloc_run_in_group_reserved(
        &self, group: u32, count: u32, goal_phys: Option<u64>, logical_start: Option<u32>,
        best_effort: bool, pa: Option<super::prealloc::PreallocRequest>, indexed: bool,
        total_blocks: u64,
    ) -> Result<Option<Vec<u64>>, MountError>
    {
        self.record_mb_group();
        let logical_offset = logical_start.map_or(0, |logical|
            self.sb.block_cluster_offset(u64::from(logical)));
        let wanted_clusters = self.sb.request_clusters(logical_offset, count)
            .ok_or(MountError::BadBlock)?;
        let group_lock = self.group_lock(group);
        // SAFETY: process context, with no spinlock held.
        let _group_guard = unsafe { group_lock.lock() };
        // SAFETY: the GDT owner is a sleepable leaf and no spinlock is held.
        let _gdt_guard = unsafe { self.gdt_lock.lock() };
        let mut gdt_bytes = self.read_gdt_bytes()?;
        let gd_orig = gdt::parse_descriptor(&gdt_bytes, group, &self.sb)?;
        let floor = if best_effort { 1 } else { wanted_clusters };
        if gd_orig.free_clusters_count < floor { return Ok(None); }
        let bbm_byte_off = gd_orig.block_bitmap * (self.sb.block_size as u64);
        let uninit = gdt::block_uninit(&gdt_bytes, group, &self.sb);
        let mut bitmap = if uninit {
            init_block_bitmap_for_group(&self.sb, &gdt_bytes, group)?
        } else {
            let bitmap = self.read_meta_byte_range(bbm_byte_off, self.sb.block_size as usize)?;
            if !crate::csum::verify_block_bitmap_csum_at(&self.sb, &gdt_bytes, group, &bitmap) {
                crate::mount::first_csum_failure(b"block-bitmap-alloc-run", group as u64, bbm_byte_off);
                return Err(MountError::BadChecksum);
            }
            bitmap
        };
        let mut disk_bitmap = bitmap.clone();
        // The bitmap contains durable claims, including a data PA currently
        // being inserted. Only the scan copy needs the reservation mask.
        self.mask_allocation_reservations(group, &mut bitmap);
        let group_blocks = super::bitmap::blocks_in_group_for(&self.sb, total_blocks, group);
        let clusters = self.sb.blocks_to_clusters_ceil(u64::from(group_blocks)) as u32;
        let stripe = self.sb.blocks_to_clusters_ceil(u64::from(self.behaviour().stripe)) as u32;
        let first_phys = group_first_block(&self.sb, group);
        let first_cluster = self.sb.block_to_cluster(first_phys);
        let goal_bit = goal_phys.and_then(|phys| {
            let cluster = self.sb.block_to_cluster(phys);
            let bit = cluster.checked_sub(first_cluster)?;
            (bit < u64::from(clusters)).then_some(bit as u32)
        });
        let goal = goal_bit.and_then(|bit| find_goal_run(
            &bitmap, clusters, wanted_clusters, first_cluster, bit, stripe));
        let aligned = if goal.is_none() && wanted_clusters >= stripe && stripe > 1 {
            self.find_contiguous_run_for_allocation(
                &bitmap, clusters, wanted_clusters, first_cluster, Some(stripe))
        } else { None };
        let start = goal.or(aligned).or_else(||
            self.find_contiguous_run_for_allocation(
                &bitmap, clusters, wanted_clusters, first_cluster, None));
        let (start, allocated_clusters) = match start {
            Some(start) => (start, wanted_clusters),
            None if best_effort => match find_longest_run(&bitmap, clusters, wanted_clusters) {
                Some(found) => found,
                None => return Ok(None),
            },
            None => return Ok(None),
        };
        let count = self.sb.blocks_in_cluster_grant(logical_offset, allocated_clusters)
            .ok_or(MountError::BadBlock)?.min(count);
        let offset = pa.map_or(0, |request| {
            if count >= request.offset.saturating_add(request.requested) { request.offset } else { 0 }
        });
        let used = pa.map_or(count, |request| request.requested.min(count - offset));
        if pa.is_some_and(|request| matches!(request.owner, super::prealloc::PreallocOwner::Group(_))) && offset != 0 {
            return Err(MountError::BadBlock);
        }
        let reservation_start = first_phys
            .checked_add(u64::from(start) * u64::from(self.sb.cluster_ratio))
            .ok_or(MountError::BadBlock)?;
        let reservation_end = reservation_start
            .checked_add(u64::from(allocated_clusters) * u64::from(self.sb.cluster_ratio))
            .ok_or(MountError::BadBlock)?
            .min(first_phys + u64::from(group_blocks));
        let grant_start = reservation_start
            .checked_add(u64::from(logical_offset))
            .ok_or(MountError::BadBlock)?;
        let claimed_start = grant_start.checked_add(u64::from(offset)).ok_or(MountError::BadBlock)?;
        let claimed_end = claimed_start.checked_add(u64::from(used)).ok_or(MountError::BadBlock)?;
        let ratio = u64::from(self.sb.cluster_ratio);
        let bitmap_start = u32::try_from((claimed_start - first_phys) / ratio)
            .map_err(|_| MountError::BadBlock)?;
        let bitmap_end = u32::try_from((claimed_end - first_phys).div_ceil(ratio))
            .map_err(|_| MountError::BadBlock)?;
        let bitmap_used = bitmap_end.checked_sub(bitmap_start).ok_or(MountError::BadBlock)?;
        for bit in bitmap_start..bitmap_start + bitmap_used {
            disk_bitmap[bit as usize >> 3] |= 1u8 << (bit & 7);
        }
        let mut gd = gd_orig;
        gd.free_clusters_count = gd.free_clusters_count.checked_sub(bitmap_used)
            .ok_or(MountError::BadBlock)?;
        gdt::write_descriptor_counters(&mut gdt_bytes, group, &self.sb, &gd)?;
        crate::csum::set_block_bitmap_csum(&self.sb, &mut gdt_bytes, group, &disk_bitmap);
        gdt::on_block_allocated(&mut gdt_bytes, group, &self.sb);
        crate::csum::stamp_group_desc_csum(&self.sb, &mut gdt_bytes, group);
        let allocated_start = first_phys.checked_add(
            u64::from(bitmap_start) * u64::from(self.sb.cluster_ratio)).ok_or(MountError::BadBlock)?;
        let allocated_end = allocated_start.checked_add(
            u64::from(bitmap_used) * u64::from(self.sb.cluster_ratio)).ok_or(MountError::BadBlock)?
            .min(first_phys + u64::from(group_blocks));
        let allocated_blocks = u32::try_from(allocated_end - allocated_start)
            .map_err(|_| MountError::BadBlock)?;
        self.publish_allocation_bounded(group, &gdt_bytes, bbm_byte_off, &disk_bitmap,
            FreeCount::Blocks(-i64::from(allocated_blocks)), total_blocks,
            self.sb.inodes_per_group.saturating_mul(
                total_blocks.saturating_sub(u64::from(self.sb.first_data_block))
                    .div_ceil(u64::from(self.sb.blocks_per_group)) as u32))?;
        self.record_mb_blocks(allocated_blocks);
        let mut trimmed = Vec::new();
        if let Some(request) = pa {
            use super::prealloc::{PreallocOwner, InodePrealloc, GroupPrealloc};
            let (prefix, tail) = super::prealloc::unclaimed_cluster_blocks(
                reservation_start..reservation_end, claimed_start..claimed_end, self.sb.cluster_ratio)
                .ok_or(MountError::BadBlock)?;
            let logical_base = logical_start.ok_or(MountError::BadBlock)?
                .checked_sub(logical_offset).ok_or(MountError::BadBlock)?;
            let logical_for = |blocks: &[u64]| -> Result<u32, MountError> {
                let delta = blocks.first().copied().unwrap_or(reservation_start)
                    .checked_sub(reservation_start).ok_or(MountError::BadBlock)?;
                logical_base.checked_add(u32::try_from(delta).map_err(|_| MountError::BadBlock)?)
                    .ok_or(MountError::BadBlock)
            };
            let mut state = self.state.lock();
            match request.owner {
                PreallocOwner::Inode(ino) => {
                    let pas = state.inode_prealloc.entry(ino).or_default();
                    if !prefix.is_empty() {
                        pas.push(InodePrealloc::new(logical_for(&prefix)?, prefix, self.sb.cluster_ratio));
                    }
                    if !tail.is_empty() {
                        pas.push(InodePrealloc::new(logical_for(&tail)?, tail, self.sb.cluster_ratio));
                    }
                }
                PreallocOwner::Group(cpu) => {
                    if !tail.is_empty() {
                        let order = super::prealloc::group_prealloc_order(request.requested);
                        let entries = state.group_prealloc.entry((cpu, group, order)).or_default();
                        entries.push(GroupPrealloc { blocks: tail, reserved: 0 });
                        trimmed.extend(super::prealloc::trim_group_preallocations(entries)
                            .into_iter().map(|pa| ((cpu, group, order), pa)));
                    }
                }
            }
        }
        self.flush_pending_tx()?;
        if indexed { self.update_group_summary(group, &disk_bitmap, clusters); }
        let granted = (0..count).map(|n| grant_start + u64::from(n)).collect();
        drop(_gdt_guard);
        drop(_group_guard);
        if !trimmed.is_empty() {
            // Trimming is opportunistic. A failed release keeps the PA
            // indexed, so the successful primary allocation remains valid.
            let _ = self.free_removed_group_prealloc(trimmed);
        }
        Ok(Some(granted))
    }
}
