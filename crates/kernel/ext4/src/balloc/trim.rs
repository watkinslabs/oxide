//! FITRIM walks the canonical allocation bitmap and discards only free runs.

use crate::{gdt, Mount};

impl Mount {
    /// Discard free clusters intersecting the requested byte range. The group
    /// mutex excludes allocation while each synchronous discard is in flight;
    /// pending frees and preallocations are masked by the allocator's single
    /// reservation owner. Returns the number of bytes submitted successfully.
    /// # C: O(groups + allocation-bitmap bits + discard requests)
    pub(crate) fn trim_free_space(&self, start: u64, len: u64, minlen: u64)
        -> vfs::KResult<u64>
    {
        if !self.dev.supports_discard() { return Err(vfs::VfsError::Eopnotsupp); }
        let limits = self.dev.queue_limits().map_err(|_| vfs::VfsError::Eio)?;
        if limits.max_discard_sectors() == 0 { return Err(vfs::VfsError::Eopnotsupp); }
        let block_size = u64::from(self.sb.block_size);
        let device_block = u64::from(self.dev.block_size());
        if block_size < device_block || !block_size.is_multiple_of(device_block) {
            return Err(vfs::VfsError::Eopnotsupp);
        }
        let mut first = start / block_size;
        let blocks = len / block_size;
        let max_blocks = self.sb.blocks_count();
        if blocks == 0 || first >= max_blocks { return Err(vfs::VfsError::Einval); }
        let mut last = first.saturating_add(blocks - 1).min(max_blocks - 1);
        let first_data = u64::from(self.sb.first_data_block);
        if last < first_data { return Ok(0); }
        first = first.max(first_data);
        last = last.max(first).min(max_blocks - 1);

        let minimum_bytes = minlen.max(u64::from(limits.discard_granularity()));
        let minimum_blocks = minimum_bytes / block_size;
        let minimum_clusters = self.sb.blocks_to_clusters_ceil(minimum_blocks);
        if minimum_clusters > u64::from(self.sb.clusters_per_group) { return Ok(0); }

        let first_group = self.group_of_block(first);
        let last_group = self.group_of_block(last);
        let mut trimmed_clusters = 0u64;
        for group in first_group..=last_group {
            let group_first = super::group_first_block(&self.sb, group);
            let cluster_count = self.sb.clusters_in_group(group);
            if cluster_count == 0 { continue; }
            let begin = if group == first_group {
                u32::try_from((first - group_first) / u64::from(self.sb.cluster_ratio))
                    .map_err(|_| vfs::VfsError::Einval)?
            } else { 0 };
            let end = if group == last_group {
                u32::try_from((last - group_first) / u64::from(self.sb.cluster_ratio))
                    .map_err(|_| vfs::VfsError::Einval)?
            } else { cluster_count - 1 };
            trimmed_clusters = trimmed_clusters.saturating_add(
                self.trim_group(group, begin, end.min(cluster_count - 1), minimum_clusters)?);
        }
        self.set_last_trim_minblks(minimum_clusters);
        Ok(trimmed_clusters.saturating_mul(u64::from(self.sb.cluster_ratio))
            .saturating_mul(block_size))
    }

    fn trim_group(&self, group: u32, begin: u32, end: u32, minimum: u64)
        -> vfs::KResult<u64>
    {
        if begin > end { return Ok(0); }
        let group_lock = self.group_lock(group);
        // SAFETY: FITRIM runs in process context and holds no spinlock.
        let _group = unsafe { group_lock.lock() };
        if self.state.lock().trimmed_groups.contains(&group)
            && minimum >= self.last_trim_minblks() {
            return Ok(0);
        }
        let mut bitmap = {
            // SAFETY: the descriptor owner follows allocation-group ownership.
            let _gdt = unsafe { self.gdt_lock.lock() };
            let descriptors = self.read_gdt_bytes().map_err(|_| vfs::VfsError::Eio)?;
            let gd = gdt::parse_descriptor(&descriptors, group, &self.sb)
                .map_err(|_| vfs::VfsError::Eio)?;
            if gdt::block_uninit(&descriptors, group, &self.sb) {
                super::init_block_bitmap_for_group(&self.sb, &descriptors, group)
                    .map_err(|_| vfs::VfsError::Eio)?
            } else {
                let bytes = self.read_metadata_block(gd.block_bitmap)
                    .map_err(|_| vfs::VfsError::Eio)?;
                if !crate::csum::verify_block_bitmap_csum_at(&self.sb, &descriptors, group, &bytes) {
                    return Err(vfs::VfsError::Eio);
                }
                bytes
            }
        };
        self.mask_allocation_reservations(group, &mut bitmap);

        let mut trimmed = 0u64;
        let mut cursor = begin;
        while cursor <= end {
            while cursor <= end && bit_is_set(&bitmap, cursor) { cursor += 1; }
            if cursor > end { break; }
            let run_start = cursor;
            while cursor <= end && !bit_is_set(&bitmap, cursor) { cursor += 1; }
            let run_clusters = u64::from(cursor - run_start);
            if run_clusters >= minimum {
                self.discard_cluster_run(group, run_start, run_clusters)?;
                trimmed = trimmed.saturating_add(run_clusters);
            }
        }
        if begin == 0 && end + 1 >= self.sb.clusters_in_group(group) {
            self.state.lock().trimmed_groups.insert(group);
        }
        Ok(trimmed)
    }

    fn discard_cluster_run(&self, group: u32, start: u32, clusters: u64)
        -> vfs::KResult<()>
    {
        let group_first = super::group_first_block(&self.sb, group);
        let group_end = group_first + u64::from(self.blocks_in_group(group));
        let first = group_first.saturating_add(u64::from(start) * u64::from(self.sb.cluster_ratio));
        let end = first.saturating_add(clusters * u64::from(self.sb.cluster_ratio)).min(group_end);
        let sectors = u64::from(self.sb.block_size) / u64::from(self.dev.block_size());
        let mut device_start = first.checked_mul(sectors).ok_or(vfs::VfsError::Einval)?;
        let mut remaining = end.saturating_sub(first).saturating_mul(sectors);
        while remaining != 0 {
            let count = remaining.min(u64::from(u32::MAX)) as u32;
            let mut request = block::BlockRequest::new_discard(device_start, count);
            self.dev.submit_sync(&mut request).map_err(|_| vfs::VfsError::Eio)?;
            device_start = device_start.saturating_add(u64::from(count));
            remaining -= u64::from(count);
        }
        Ok(())
    }
}

fn bit_is_set(bitmap: &[u8], bit: u32) -> bool {
    bitmap[bit as usize >> 3] & (1 << (bit & 7)) != 0
}

