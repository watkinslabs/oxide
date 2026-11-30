use alloc::vec::Vec;
use crate::{gdt, Mount, MountError};

impl Mount {
    /// Release all unconsumed inode PAs through the normal bitmap owner. # C: O(N PA blocks)
    pub(crate) fn release_inode_prealloc(&self, ino: u32) -> Result<(), MountError> {
        // Like Linux's inode preallocation list, these blocks are free in the
        // on-disk bitmap and reserved only in the in-memory buddy view.  Drop
        // the reservation; there is no bitmap transaction to perform here.
        let gdt_bytes = self.read_gdt_bytes()?;
        let pas = self.state.lock().inode_prealloc.remove(&ino).unwrap_or_default();
        let mut released = Vec::new();
        for pa in pas {
            released.extend(pa.blocks.into_iter().zip(pa.used).filter_map(|(block, used)| (!used).then_some(block)));
        }
        let mut s = self.state.lock();
        for block in released {
            let Ok((group, bit)) = self.locate_block(block) else { continue };
            let Ok(gd) = gdt::parse_descriptor(&gdt_bytes, group, &self.sb) else { continue };
            let off = gd.block_bitmap * self.sb.block_size as u64;
            if let Some(bitmap) = s.block_bitmap_cache.get_mut(&off) {
                bitmap[bit as usize >> 3] &= !(1 << (bit & 7));
                let order = crate::balloc::scan::largest_free_order(bitmap, self.blocks_in_group(group));
                let avg = crate::balloc::scan::average_fragment_order(bitmap, self.blocks_in_group(group));
                let old_order = s.group_free_order.insert(group, order.unwrap_or(0));
                crate::balloc::scan::replace_order_index(&mut s.group_free_order_index, group, old_order, order);
                if order.is_none() { s.group_free_order.remove(&group); }
                let old_avg = s.group_avg_fragment_order.insert(group, avg.unwrap_or(0));
                crate::balloc::scan::replace_order_index(&mut s.group_avg_fragment_index, group, old_avg, avg);
                if avg.is_none() { s.group_avg_fragment_order.remove(&group); }
            }
        }
        Ok(())
    }

    /// Release every inode PA before the mount's final state disappears. # C: O(N PA blocks)
    pub(crate) fn release_all_inode_prealloc(&self) -> Result<(), MountError> {
        let inos: Vec<u32> = self.state.lock().inode_prealloc.keys().copied().collect();
        let mut first = None;
        for ino in inos {
            if let Err(e) = self.release_inode_prealloc(ino) {
                if first.is_none() { first = Some(e); }
            }
        }
        first.map_or(Ok(()), Err)
    }

    /// Release all reusable locality PAs by removing only their in-memory
    /// masks; the disk bitmap already records these blocks as free. # C: O(N PA blocks)
    pub(crate) fn release_all_group_prealloc(&self) -> Result<(), MountError> {
        let gdt_bytes = self.read_gdt_bytes()?;
        let pas = core::mem::take(&mut self.state.lock().group_prealloc);
        let mut s = self.state.lock();
        for ((_, _, _), entries) in pas {
            for pa in entries {
                for block in pa.blocks {
                    let Ok((group, bit)) = self.locate_block(block) else { continue };
                    let Ok(gd) = gdt::parse_descriptor(&gdt_bytes, group, &self.sb) else { continue };
                    let off = gd.block_bitmap * self.sb.block_size as u64;
                    if let Some(bitmap) = s.block_bitmap_cache.get_mut(&off) {
                        bitmap[bit as usize >> 3] &= !(1 << (bit & 7));
                        let order = crate::balloc::scan::largest_free_order(bitmap, self.blocks_in_group(group));
                        let avg = crate::balloc::scan::average_fragment_order(bitmap, self.blocks_in_group(group));
                        let old_order = s.group_free_order.insert(group, order.unwrap_or(0));
                        crate::balloc::scan::replace_order_index(&mut s.group_free_order_index, group, old_order, order);
                        if order.is_none() { s.group_free_order.remove(&group); }
                        let old_avg = s.group_avg_fragment_order.insert(group, avg.unwrap_or(0));
                        crate::balloc::scan::replace_order_index(&mut s.group_avg_fragment_index, group, old_avg, avg);
                        if avg.is_none() { s.group_avg_fragment_order.remove(&group); }
                    }
                }
            }
        }
        Ok(())
    }

    /// Discard complete locality PAs until at least `needed` blocks are
    /// reclaimable. Linux discards whole PAs, so the result may exceed the
    /// request but never splits a reservation.
    /// # C: O(N PA blocks)
    pub(crate) fn discard_group_preallocations(&self, needed: u32) -> Result<u32, MountError> {
        if needed == 0 { return Ok(0); }
        let mut released = Vec::new();
        let mut free = 0u32;
        let gdt_bytes = self.read_gdt_bytes()?;
        let mut pending: Vec<_> = core::mem::take(&mut self.state.lock().group_prealloc)
            .into_iter().collect();
        // Linux walks block groups in filesystem order. The map is keyed by
        // CPU first, so iterating it directly would make reclaim order depend
        // on locality ownership rather than the canonical group lifecycle.
        for group in 0..self.sb.group_count() {
            if free >= needed { break; }
            for (key, entries) in &mut pending {
                if key.1 != group || free >= needed { continue; }
                let mut keep = Vec::new();
                for pa in core::mem::take(entries) {
                    if free < needed {
                        free = free.saturating_add(pa.blocks.len() as u32);
                        released.extend(pa.blocks);
                    } else {
                        keep.push(pa);
                    }
                }
                *entries = keep;
            }
        }
        let mut remaining = alloc::collections::BTreeMap::new();
        for (key, entries) in pending {
            if !entries.is_empty() { remaining.insert(key, entries); }
        }
        self.state.lock().group_prealloc = remaining;
        let mut s = self.state.lock();
        for block in released {
            let Ok((group, bit)) = self.locate_block(block) else { continue };
            let Ok(gd) = gdt::parse_descriptor(&gdt_bytes, group, &self.sb) else { continue };
            let off = gd.block_bitmap * self.sb.block_size as u64;
            if let Some(bitmap) = s.block_bitmap_cache.get_mut(&off) {
                bitmap[bit as usize >> 3] &= !(1 << (bit & 7));
                let order = crate::balloc::scan::largest_free_order(bitmap, self.blocks_in_group(group));
                let avg = crate::balloc::scan::average_fragment_order(bitmap, self.blocks_in_group(group));
                let old_order = s.group_free_order.insert(group, order.unwrap_or(0));
                crate::balloc::scan::replace_order_index(&mut s.group_free_order_index, group, old_order, order);
                if order.is_none() { s.group_free_order.remove(&group); }
                let old_avg = s.group_avg_fragment_order.insert(group, avg.unwrap_or(0));
                crate::balloc::scan::replace_order_index(&mut s.group_avg_fragment_index, group, old_avg, avg);
                if avg.is_none() { s.group_avg_fragment_order.remove(&group); }
            }
        }
        Ok(free)
    }
}
