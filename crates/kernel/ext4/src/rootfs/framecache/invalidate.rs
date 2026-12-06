// Page-cache range eviction: the UNCONDITIONAL removal `truncate`/hole-punch
// needs, and the BEST-EFFORT one `POSIX_FADV_DONTNEED` needs. Split out of
// `framecache.rs` per `08§7` (file-length cap); the parent owns state and the
// read/write hot paths.
//
// The two are not interchangeable. Truncate removes bytes, so a page that
// survived would serve stale post-EOF data; the hint removes nothing, so a
// page that is mapped, dirty, or under writeback must survive or the cache
// stops being the single object every mapper of the inode shares.

use alloc::vec::Vec;

use super::{remove_cache_page, Ext4FrameStore, FileCachePage, PG};
#[path = "invalidate/resident_tail.rs"]
mod resident_tail;

/// Is a resident page safely droppable by a best-effort invalidate? A page is
/// evictable only when nothing else owns its residency: no page table maps it,
/// no modification is waiting to reach the backing store, and no flush is in
/// flight over it. Any of the three makes the drop either a data loss or an
/// unshare of a live mapping, and the hint's contract is to SKIP such a page,
/// not to force it. # C: O(1)
pub(crate) fn evictable(mapped: bool, dirty: bool, under_writeback: bool) -> bool {
    !mapped && !dirty && !under_writeback
}

impl Ext4FrameStore {
    /// Flush has already made this byte range clean; now perform Linux's
    /// pre-DIO `invalidate_inode_pages2_range()` admission.  A page that is
    /// still mapped or otherwise busy cannot be detached safely, so report
    /// failure and let the caller fall back to buffered I/O before issuing
    /// any direct request.  Caller holds `invalidate_lock` exclusively.
    /// # C: O(resident pages in range)
    pub(crate) fn invalidate_clean_pages(&self, start: u64, end: u64) -> bool {
        if start >= end { return true; }
        let first = start / PG as u64;
        let after = end.div_ceil(PG as u64);
        self.try_invalidate_pages(first, after - 1);
        self.pages.lock().range(first..after).next().is_none()
    }

    /// Reflect a committed zero range into resident frames, including a
    /// partial page or a frame already mapped by a shared reader.
    /// # C: O(resident pages in range + resident bytes zeroed)
    pub(crate) fn zero_cached_range(&self, start: u64, end: u64) -> vfs::KResult<()> {
        let first = start / PG as u64;
        let after = end.div_ceil(PG as u64);
        let indices: Vec<u64> = self.pages.lock().range(first..after).map(|(&idx, _)| idx).collect();
        for idx in indices {
            let pa = self.lock_cache_page(idx)?;
            let Some(base) = pmm::setup::frame_ptr(pa) else {
                self.unlock_cache_page(pa);
                return Err(vfs::VfsError::Eio);
            };
            let origin = idx * PG as u64;
            let left = start.saturating_sub(origin) as usize;
            let right = (end - origin).min(PG as u64) as usize;
            // SAFETY: the page lock and transient object reference keep this
            // frame stable. Both offsets are bounded by the intersected page.
            unsafe { core::ptr::write_bytes(base.add(left), 0, right - left); }
            #[cfg(feature = "debug-fillverify")]
            self.sums.lock().insert(idx, super::debug::page_sum(base));
            self.unlock_cache_page(pa);
        }
        Ok(())
    }

    /// Keep the prefix of the last folio, including dirty bytes. Revoke file
    /// and private mappings beyond EOF before and after removing cache pages.
    /// Caller holds the mapping semaphore exclusively. # C: O(resident pages + VMAs)
    pub(crate) fn truncate_pages(&self, inode: &vfs::Inode, size: u64) -> vfs::KResult<()> {
        let prepared = self.prepare_cache_truncate(size)?;
        let bs = u64::from(self.st.mount.sb.block_size);
        self.delayed.discard(&self.st.mount, self.ino, size.div_ceil(bs)..u64::MAX)
            .map_err(|e| super::super::fserror::report(&self.st, e))?;
        prepared.complete(inode);
        Ok(())
    }

    /// Release delayed reservations before an operation retires cached bytes.
    /// # C: O(reservations + resident pages in range)
    pub(crate) fn invalidate_range_checked(&self, start: u64, end: u64) -> vfs::KResult<usize> {
        let bs = u64::from(self.st.mount.sb.block_size);
        let range = start.div_ceil(bs)..if end == u64::MAX { end } else { end / bs };
        self.delayed.discard(&self.st.mount, self.ino, range).map_err(|e| super::super::fserror::report(&self.st, e))?;
        Ok(self.invalidate_range(start, end))
    }

    /// Retire resident cache images after the owning operation prepared its
    /// reservation/accounting changes. This MappingOps teardown performs no
    /// fallible filesystem work and never releases delayed reservations.
    /// # C: O(resident pages in range)
    pub(crate) fn invalidate_range(&self, start: u64, end: u64) -> usize {
        let lo = start.div_ceil(PG as u64);                 // first fully covered page
        let hi = if end == u64::MAX { u64::MAX } else { end / PG as u64 }; // exclusive
        if lo >= hi { return 0; }
        let mut n = 0;
        loop {
            let page = {
                let mut pages = self.pages.lock();
                let index = pages.range(lo..hi).next().map(|(&index, _)| index);
                index.and_then(|index| remove_cache_page(&mut pages, index))
            };
            let Some(page) = page else { break; };
            // SAFETY: cache removal transferred this exact file-mapping edge.
            unsafe { pmm::setup::clear_file_rmap_for_pa(page.pa); }
            // SAFETY: removing the canonical entry transfers its single object reference here.
            unsafe { pmm::setup::dec_object_ref_and_maybe_free_frame(page.pa); }
            cgroup::uncharge_memory(page.cgid, cgroup::MemoryKind::File, PG as u64);
            n += 1;
        }
        if n != 0 { vfs::memory_accounting::account_file_cache_remove(n as u64); }
        {
            let pages = self.pages.lock();
            self.release_resident_cache_if_empty_locked(pages.is_empty());
        }
        let mut discarded = 0;
        let mut dirty = self.dirty.lock();
        while let Some(index) = dirty.range(lo..hi).next().map(|(&index, _)| index) {
            dirty.remove(&index);
            discarded += 1;
        }
        drop(dirty);
        if discarded != 0 { vfs::memory_accounting::account_file_cache_discard_dirty(discarded); }
        // Truncation removes the index entirely, shadow included — a refault
        // there is a new page, not a returning one.
        self.shadows.lock().retain(|&i, _| i < lo || i >= hi);
        #[cfg(feature = "debug-fillverify")]
        self.sums.lock().retain(|&i, _| i < lo || i >= hi);
        n
    }

    /// Best-effort eviction over the INCLUSIVE page-index range
    /// `[start_idx, end_idx]` (Linux `invalidate_mapping_pages`), the
    /// `POSIX_FADV_DONTNEED` primitive. Only clean, unmapped, not-under-
    /// writeback pages are dropped; anything else is left exactly as it was —
    /// no dirty tag cleared, no frame released, no shadow left behind. A page
    /// whose PMM page lock is held is skipped too: that lock means an I/O
    /// transaction owns the frame right now.
    ///
    /// No eviction shadow is recorded for what this drops. A shadow exists so
    /// reclaim can later judge a refault's recency; a page the OWNER asked to
    /// discard carries no such signal, and stamping one would let a DONTNEED
    /// loop mint unbounded workingset metadata for pages nobody wants.
    ///
    /// Returns the number of indices invalidated — frames dropped plus stale
    /// eviction shadows cleared, which is what the range no longer holds.
    /// # C: O(pages in range)
    pub(crate) fn try_invalidate_pages(&self, start_idx: u64, end_idx: u64) -> usize {
        if start_idx > end_idx { return 0; }
        let hi = end_idx.saturating_add(1); // exclusive
        let cands: Vec<(u64, u64)> = {
            let g = self.pages.lock();
            g.range(start_idx..hi).map(|(&idx, page)| (idx, page.pa)).collect()
        };
        let mut victims: Vec<(u64, FileCachePage)> = Vec::new();
        for (idx, pa) in cands {
            // A page under active I/O is skipped rather than waited on: the
            // advice is a hint, and blocking on it would make a "free some
            // memory" call as slow as the read it collides with.
            if !pmm::setup::try_lock_page(pa) { continue; }
            let mapped = pmm::setup::frame_mapcount(pa) != 0;
            let dirty = self.dirty.lock().contains_key(&idx);
            let under_writeback = self.writeback.lock().contains_key(&idx);
            let mut taken = None;
            if evictable(mapped, dirty, under_writeback) {
                let mut g = self.pages.lock();
                // Re-check under the pages lock: the frame may have been
                // replaced between the snapshot above and this removal.
                if g.get(&idx).map(|page| page.pa) == Some(pa) {
                    taken = remove_cache_page(&mut g, idx);
                }
            }
            if taken.is_some() {
                // SAFETY: page lock excludes a concurrent fault/reclaim owner
                // transition while this cache edge is unpublished.
                unsafe { pmm::setup::clear_file_rmap_for_pa(pa); }
            }
            let _ = pmm::setup::unlock_page(pa);
            if let Some(page) = taken {
                #[cfg(feature = "debug-fillverify")]
                self.sums.lock().remove(&idx);
                victims.push((idx, page));
            }
        }
        let n = victims.len();
        if n != 0 { vfs::memory_accounting::account_file_cache_remove(n as u64); }
        for (_, page) in victims {
            // SAFETY: frame unpublished from the store under its page lock, and
            // it was unmapped at that moment; release the store's own object
            // reference, which frees the frame only once every other reference
            // (a racing reader's transient pin) has also gone.
            unsafe { pmm::setup::dec_object_ref_and_maybe_free_frame(page.pa); }
            cgroup::uncharge_memory(page.cgid, cgroup::MemoryKind::File, PG as u64);
        }
        {
            let pages = self.pages.lock();
            self.release_resident_cache_if_empty_locked(pages.is_empty());
        }
        // Stale shadows in the range are cleared and counted: the caller has
        // declared it wants nothing from this range, history included.
        let shadows_cleared = {
            let mut s = self.shadows.lock();
            let ids: Vec<u64> = s.range(start_idx..hi).map(|(&i, _)| i).collect();
            for i in &ids { s.remove(i); }
            ids.len()
        };
        n + shadows_cleared
    }
}

#[cfg(test)]
mod tests {
    use super::evictable;

    /// A clean, unmapped, quiescent page is the only droppable one. The three
    /// refusals are each a distinct defect if dropped: evicting a MAPPED page
    /// unshares a live `MAP_SHARED` mapping (the next mapper refills a new
    /// frame and the two stop aliasing), evicting a DIRTY page loses the
    /// modification, and evicting one under WRITEBACK pulls the frame out from
    /// under an in-flight flush. # C: O(1)
    #[test]
    fn only_clean_unmapped_quiescent_pages_are_evictable() {
        assert!(evictable(false, false, false));
        assert!(!evictable(true, false, false));
        assert!(!evictable(false, true, false));
        assert!(!evictable(false, false, true));
        // Any combination containing a refusal is a refusal.
        assert!(!evictable(true, true, true));
        assert!(!evictable(true, false, true));
    }
}
