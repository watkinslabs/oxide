//! Claim physical blocks whose addresses are fixed by a reservation or a redo record.
use core::ops::Range;
use crate::{gdt, Mount, MountError};

/// Assignment owns every intersected cluster; release owns only clusters wholly
/// covered by the requested range. The latter is Linux's partial-cluster rule.
fn assigned_cluster_range(first: u32, end: u32, group_blocks: u32, ratio: u32,
    assigned: bool) -> Range<u32> {
    let start = if assigned { first / ratio } else { first.div_ceil(ratio) };
    let stop = if assigned || end == group_blocks { end.div_ceil(ratio) } else { end / ratio };
    start..stop
}

impl Mount {
    pub(crate) fn set_assigned_blocks(&self, start: u64, count: u32, assigned: bool) -> Result<u32, MountError> {
        self.update_assigned_blocks(start, count, assigned, |_| {})
    }

    pub(crate) fn update_assigned_blocks(&self, mut start: u64, mut count: u32, assigned: bool,
        mut changed_bit: impl FnMut(u64)) -> Result<u32, MountError> {
        self.check_inode_blocks(start, u64::from(count))?;
        let mut changed = 0u32;
        let indexed = self.optimize_scan();
        while count != 0 {
            let (group, first) = self.locate_block_offset(start)?;
            let len = count.min(self.sb.blocks_per_group - first);
            let ratio = self.sb.cluster_ratio;
            let group_blocks = self.blocks_in_group(group);
            let request_end = first.checked_add(len).ok_or(MountError::BadBlock)?;
            let clusters = assigned_cluster_range(first, request_end, group_blocks, ratio, assigned);
            let lock = self.group_lock(group);
            // SAFETY: the allocation-group lock precedes the descriptor lock in process context.
            let _group = unsafe { lock.lock() };
            // SAFETY: this sleepable descriptor owner is acquired without a spinlock.
            let _gdt = unsafe { self.gdt_lock.lock() };
            let mut descriptors = self.read_gdt_bytes()?;
            let mut gd = gdt::parse_descriptor(&descriptors, group, &self.sb)?;
            let off = gd.block_bitmap * u64::from(self.sb.block_size);
            let mut disk = if gdt::block_uninit(&descriptors, group, &self.sb) {
                super::init_block_bitmap_for_group(&self.sb, &descriptors, group)?
            } else {
                let bytes = self.read_meta_byte_range(off, self.sb.block_size as usize)?;
                if !crate::csum::verify_block_bitmap_csum_at(&self.sb, &descriptors, group, &bytes) {
                    return Err(MountError::BadChecksum);
                }
                bytes
            };
            let group_first = super::group_first_block(&self.sb, group);
            let group_end = group_first + u64::from(group_blocks);
            let mut changed_blocks = alloc::vec::Vec::new();
            for cluster in clusters {
                let mask = 1 << (cluster & 7);
                let byte = &mut disk[(cluster / 8) as usize];
                if (*byte & mask != 0) != assigned {
                    let cluster_start = group_first + u64::from(cluster) * u64::from(ratio);
                    let cluster_end = (cluster_start + u64::from(ratio)).min(group_end);
                    self.check_inode_blocks(cluster_start, cluster_end - cluster_start)?;
                    if assigned {
                        let pending = self.state.lock();
                        if (cluster_start..cluster_end).any(|block| pending.pending_frees.contains(block)) {
                            return Err(MountError::BadBlock);
                        }
                    }
                    if assigned { *byte |= mask; } else { *byte &= !mask; }
                    changed_blocks.extend(cluster_start..cluster_end);
                }
            }
            let changed_clusters = changed_blocks.len().div_ceil(ratio as usize) as u32;
            if changed_clusters != 0 {
                gd.free_clusters_count = if assigned { gd.free_clusters_count.checked_sub(changed_clusters) }
                    else { gd.free_clusters_count.checked_add(changed_clusters) }.ok_or(MountError::BadBlock)?;
                gdt::write_descriptor_counters(&mut descriptors, group, &self.sb, &gd)?;
                crate::csum::set_block_bitmap_csum(&self.sb, &mut descriptors, group, &disk);
                gdt::on_block_allocated(&mut descriptors, group, &self.sb);
                crate::csum::stamp_group_desc_csum(&self.sb, &mut descriptors, group);
                let changed_count = i64::try_from(changed_blocks.len()).map_err(|_| MountError::BadBlock)?;
                let delta = if assigned { -changed_count } else { changed_count };
                self.publish_allocation_change(group, &descriptors, off, &disk, super::FreeCount::Blocks(delta),
                    &[], |_, _| Ok(()), if assigned { &[] } else { &changed_blocks })?;
                for block in changed_blocks { changed_bit(block); }
                if indexed { self.update_group_summary(group, &disk, self.sb.clusters_in_group(group)); }
                changed = changed.checked_add(u32::try_from(changed_count).map_err(|_| MountError::BadBlock)?)
                    .ok_or(MountError::BadBlock)?;
            }
            start += u64::from(len);
            count -= len;
        }
        Ok(changed)
    }
}

#[cfg(test)]
mod tests {
    use super::assigned_cluster_range;

    #[test]
    fn assignment_rounds_out_to_every_intersected_cluster() {
        assert_eq!(assigned_cluster_range(2, 14, 32, 8, true), 0..2);
    }

    #[test]
    fn release_keeps_partially_covered_clusters() {
        assert_eq!(assigned_cluster_range(2, 14, 32, 8, false), 1..1);
        assert_eq!(assigned_cluster_range(2, 16, 32, 8, false), 1..2);
    }

    #[test]
    fn release_accepts_the_short_final_cluster() {
        assert_eq!(assigned_cluster_range(16, 18, 18, 8, false), 2..3);
    }
}
