// Dirty-page flush: takes the dirty-index set, plans a clamped-to-size read
// of each surviving page under one `pages` lock, then issues the actual
// block I/O (bounded adjacent-page clusters, one journal transaction) with
// that lock dropped. Split out of `framecache.rs` per `08§7` (file-length
// cap) — this module owns the plan/flush machinery; the parent owns state
// and the read/write hot paths.

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use super::{Ext4FrameStore, PG};

/// One writeback admitted before final inode eviction.  The counter spans the
/// complete dirty-tag removal, page copy and journal I/O sequence.
struct WritebackGuard { store: Arc<Ext4FrameStore> }

impl Drop for WritebackGuard {
    fn drop(&mut self) { self.store.finish_writeback(); }
}

fn finish_writeback(writeback: &mut BTreeMap<u64, u32>, idxs: &[(u64,u8)]) {
    for (idx, _) in idxs {
        let Some(count) = writeback.get_mut(idx) else { continue };
        *count -= 1;
        if *count == 0 { writeback.remove(idx); }
    }
}

/// Select adjacent dirty filesystem blocks starting at the cursor, capped at
/// the device clustering window. A sparse gap never inflates the credit plan.
fn dirty_run(dirty: &BTreeMap<u64, u8>, cursor: u64, hi: u64, bs: u64) -> Option<(u64, usize)> {
    let mut first = None;
    let mut end = cursor;
    for (&idx, &bits) in dirty.range(cursor / PG as u64..hi) {
        let page = idx * PG as u64;
        for bit in 0..PG as u64 / bs {
            if bits & (1 << bit) == 0 { continue; }
            let at = page + bit * bs;
            if at < cursor { continue; }
            if let Some(start) = first {
                if at != end || end - start >= crate::extent_rw::DATA_WRITE_CLUSTER_BYTES as u64 {
                    return Some((start, (end - start) as usize));
                }
            } else { first = Some(at); }
            end = at + bs;
        }
    }
    first.map(|start| (start, (end - start) as usize))
}

impl Ext4FrameStore {
    fn finish_writeback(&self) {
        if self.active_writebacks.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.writeback_wait.wake_all();
        }
    }

    /// Enter writeback unless final eviction has started.  The second flag
    /// test closes `false read -> eviction publishes -> counter increment`:
    /// eviction may observe zero in that window, but this entrant then sees
    /// `evicting` and retires without touching storage. # C: O(1)
    fn begin_writeback(&self) -> Option<WritebackGuard> {
        if self.evicting.load(Ordering::Acquire) { return None; }
        self.active_writebacks.fetch_add(1, Ordering::AcqRel);
        if self.evicting.load(Ordering::Acquire) {
            self.finish_writeback();
            return None;
        }
        Some(WritebackGuard { store: self.self_arc() })
    }

    /// Flush dirty filesystem-block granules via `Mount::write_at` (journaled).
    /// EOF-tail zeroing intentionally writes the complete tagged granule.
    /// # C: O(N_dirty)
    pub(crate) fn writeback(&self) -> Result<(), ()> {
        self.writeback_range(0, u64::MAX)
    }

    /// Flush dirty pages in this byte range. Claim only the granules covered
    /// by an admitted window; later windows retain their original dirty tags.
    /// # C: O(dirty blocks in range + mapping and journal I/O)
    pub(crate) fn writeback_range(&self, start: u64, end: u64) -> Result<(), ()> {
        if start >= end { return Ok(()); }
        let Some(_active) = self.begin_writeback() else { return Ok(()); };
        let bs = u64::from(self.st.mount.sb.block_size).min(PG as u64);
        let mut cursor = start / PG as u64 * PG as u64;
        let hi = end.div_ceil(PG as u64);
        while cursor / (PG as u64) < hi {
            let run = {
                let _mapping = self.lock_writeback_idle(cursor, end);
                let dirty = self.dirty.lock();
                dirty_run(&dirty, cursor, hi, bs)
            };
            let Some((offset, length)) = run else { break };
            let (length, handle, mapping, activation) = self.lock_write_window(offset, length)
                .map_err(|e| { crate::rootfs::fserror::report(&self.st, e); })?;
            let after = offset + length as u64;
            if self.writeback.lock().range(offset / PG as u64..after.div_ceil(PG as u64)).next().is_some() {
                // A writer won the planning interval. Retire the unused grant
                // before waiting for its publication or retrying its dirty tags.
                continue;
            }
            cursor = after;
            let pages = self.take_dirty_window(offset, cursor);
            if !pages.is_empty() { self.writeback_idxs(pages, handle, mapping, activation)?; }
        }
        Ok(())
    }

    /// Caller holds mapping exclusion while checking that no buffered IO can
    /// race a direct mapping snapshot or a range change.
    /// # C: O(log dirty pages + log in-flight pages)
    pub(crate) fn range_is_clean(&self, start: u64, end: u64) -> bool {
        if start >= end { return true; }
        let range = start / PG as u64..end.div_ceil(PG as u64);
        self.dirty.lock().range(range.clone()).next().is_none() &&
            self.writeback.lock().range(range).next().is_none()
    }

    /// Dirty or in-flight page-cache state still owned by this mapping.
    /// # C: O(1)
    pub(crate) fn has_dirty_pages(&self) -> bool {
        !self.dirty.lock().is_empty() || !self.writeback.lock().is_empty()
    }

    /// Return mapping exclusion only after all previously claimed pages in
    /// range have completed journal publication and any required redirtying.
    /// # C: O(log in-flight pages) per recheck
    pub(crate) fn lock_writeback_idle(&self, start: u64, end: u64) -> sched::rwsem::RwSemWriteGuard<'_, ()> {
        let range = start / PG as u64..end.div_ceil(PG as u64);
        loop {
            // SAFETY: no journal handle or page lock is held across this wait.
            let mapping = unsafe { self.invalidate_lock.write() };
            if start >= end || self.writeback.lock().range(range.clone()).next().is_none() { return mapping; }
            drop(mapping);
            // SAFETY: completion needs only the released mapping semaphore.
            unsafe { sched::live::wait_event_uninterruptible(&self.writeback_wait,
                || self.writeback.lock().range(range.clone()).next().is_none()); }
        }
    }

    /// An overlapping writer can win the unlock/relock interval after a
    /// flush. Check its dirty pages again under exclusive cache ownership.
    /// # C: O(dirty range writeback + lock rechecks)
    pub(crate) fn lock_clean_range(&self, start: u64, end: u64)
        -> Result<sched::rwsem::RwSemWriteGuard<'_, ()>, ()> {
        loop {
            let mapping = self.lock_writeback_idle(start, end);
            if self.range_is_clean(start, end) { return Ok(mapping); }
            drop(mapping);
            self.writeback_range(start, end)?;
        }
    }

    fn take_dirty_window(&self, start: u64, end: u64) -> Vec<(u64, u8)> {
        let mut dirty = self.dirty.lock();
        let mut writeback = self.writeback.lock();
        let mut kept_dirty = 0;
        let pages: Vec<_> = dirty.range_mut(start / PG as u64..end.div_ceil(PG as u64))
            .filter_map(|(&idx, bits)| {
                let offset = idx * PG as u64;
                let mask = self.dirty_mask(start.max(offset), end.min(offset + PG as u64));
                let claimed = *bits & mask;
                if claimed == 0 { return None; }
                *bits &= !claimed;
                if *bits != 0 { kept_dirty += 1; }
                *writeback.entry(idx).or_insert(0) += 1;
                Some((idx, claimed))
            }).collect();
        for &(idx, _) in &pages {
            if dirty.get(&idx) == Some(&0) { dirty.remove(&idx); }
        }
        vfs::memory_accounting::account_file_cache_writeback_begin(pages.len() as u64);
        vfs::memory_accounting::account_file_cache_dirty(kept_dirty);
        pages
    }

    /// Flush the given (already-cleared) dirty page indices to disk. Block I/O
    /// runs WITHOUT the `pages` lock held. Preparation failures return claimed
    /// pages to dirty ownership; failed submissions retain their retry granules.
    #[inline(never)]
    fn writeback_idxs(&self, idxs: Vec<(u64,u8)>, handle: crate::mount::JournalScope<'_>,
        mapping: sched::rwsem::RwSemWriteGuard<'_, ()>, activation: sched::rwsem::RwSemReadGuard<'_, ()>) -> Result<(), ()> {
        if idxs.is_empty() { return Ok(()); }
        #[cfg(feature = "debug-faultcost")]
        let _src = crate::WriteSource::data_writeback();
        #[cfg(feature = "debug-fsync-latency")]
        let writeback_started_ns = crate::fsync_latency::now_ns();
        let crypt = match crate::rootfs::inode::crypt::regular_info(&self.st, self.ino) {
            Ok(info) => info,
            Err(_) => {
                self.finish_pages(&idxs, idxs.iter().copied().collect());
                return Err(());
            }
        };
        // Plan under the lock: (idx, page_start, len). No I/O here.
        let mut plan: Vec<(u64, u64, usize)> = Vec::new();
        {
            let g = self.pages.lock();
            for (idx, mask) in &idxs {
                if g.contains_key(idx) {
                    let page_start = *idx * PG as u64;
                    let granule = (self.st.mount.sb.block_size as usize).min(PG);
                    let mut sub = 0;
                    while sub < PG {
                        if mask & (1 << (sub / granule)) == 0 { sub += granule; continue; }
                        let start = sub;
                        sub += granule;
                        while sub < PG && mask & (1 << (sub / granule)) != 0 { sub += granule; }
                        plan.push((*idx, page_start + start as u64, sub - start));
                    }
                }
            }
        }
        let mut failed = false;
        // Batch every dirty page of this writeback into ONE journal transaction
        // (Linux jbd2 model), and issue adjacent page-cache frames as bounded
        // clusters. A page-at-a-time call makes `Mount::write_at`'s physical-run
        // coalescer see only one 4KiB block, recreating synchronous per-page
        // I/O for systemd-hwdb. Linux writeback constructs bounded contiguous
        // BIOs from adjacent dirty cache pages; our byte-oriented block API
        // uses this temporary cluster buffer for the same ownership and order.
        let mut submitted = 0;
        let rv = self.st.mount.run_journaled_joined(|m| {
            let mut cursor = 0usize;
            while cursor < plan.len() {
                if cursor != 0 && (cursor & 0x0f) == 0 {
                    // Linux writeback paths contain cond_resched() points; a
                    // large fsync must not monopolize the CPU while flushing
                    // hundreds of dirty pages from one address_space.
                    let _ = sched::live::cond_resched();
                }
                let (_, page_start, _) = plan[cursor];
                let mut cluster = Vec::with_capacity(crate::extent_rw::DATA_WRITE_CLUSTER_BYTES);
                let mut next_start = page_start;
                let mut next = cursor;
                while next < plan.len() {
                    let (_, candidate_start, len) = plan[next];
                    if candidate_start != next_start
                        || (!cluster.is_empty()
                            && cluster.len().saturating_add(len) > crate::extent_rw::DATA_WRITE_CLUSTER_BYTES)
                    {
                        break;
                    }
                    // Resolve, pin, and lock at point of use. Linux writeback
                    // retains its page-cache reference before locking; holding
                    // only a raw frame address across planning lets reclaim
                    // turn a transient race into userspace EIO.
                    let pa = match self.lock_cache_page(plan[next].0) {
                        Ok(pa) => pa,
                        Err(_) => {
                            #[cfg(any(feature = "debug-boot", feature = "debug-eio"))]
                            crate::rootfs::fserror::log_eio_leg(
                                b"writeback", b"lock-cache-page", self.ino, plan[next].0);
                            #[cfg(feature = "debug-fillverify")]
                            {
                                klog::write_raw(b"[WRITEBACK-ERR lock ino=");
                                klog::write_dec_u64(self.ino as u64);
                                klog::write_raw(b" page=");
                                klog::write_dec_u64(plan[next].0);
                                klog::write_raw(b"]\n");
                            }
                            failed = true;
                            break;
                        }
                    };
                    pmm::setup::clean_file_page_mappings(pa, plan[next].0);
                    let base = match pmm::setup::frame_ptr(pa) {
                        Some(base) => base,
                        None => {
                            #[cfg(any(feature = "debug-boot", feature = "debug-eio"))]
                            crate::rootfs::fserror::log_eio_leg(
                                b"writeback", b"frame-ptr", self.ino, plan[next].0);
                            self.unlock_cache_page(pa); failed = true; break;
                        }
                    };
                    // Verify the live frame while the store pin and page lock
                    // are held when the optional reclaim diagnostic is armed.
                    #[cfg(feature = "debug-framecache-verify")]
                    super::verify::verify_pa_live(self.ino, plan[next].0, pa, "writeback_idxs");
                    // SAFETY: pa is pinned and page-locked by lock_cache_page;
                    // [0, len) is within the page.
                    let slice = unsafe { core::slice::from_raw_parts(base.add((candidate_start % PG as u64) as usize), len) };
                    cluster.extend_from_slice(slice);
                    self.unlock_cache_page(pa);
                    next_start += len as u64;
                    next += 1;
                }
                if !cluster.is_empty() {
                    let conversion = crate::extent_rw::delalloc::Conversion::new(m, self, &activation);
                    if let Err(_error) = m.write_at_joined(self.ino, page_start, &cluster,
                        &conversion, crypt.as_deref()) {
                        #[cfg(any(feature = "debug-boot", feature = "debug-eio"))]
                        crate::rootfs::fserror::log_eio(b"writeback", &_error);
                        #[cfg(feature = "debug-fillverify")]
                        {
                            klog::write_raw(b"[WRITEBACK-ERR data ino=");
                            klog::write_dec_u64(self.ino as u64);
                            klog::write_raw(b" off=");
                            klog::write_dec_u64(page_start);
                            klog::write_raw(b" bytes=");
                            klog::write_dec_u64(cluster.len() as u64);
                            klog::write_raw(b"]\n");
                        }
                        failed = true;
                    } else { submitted = next; }
                }
                if failed { break; }
                cursor = if next == cursor { cursor + 1 } else { next };
            }
            if failed && submitted == 0 { Err(crate::mount::MountError::BlockIo) } else { Ok(()) }
        });
        drop(mapping);
        drop(activation);
        let rv = handle.finish_deferred(rv);
        // SAFETY: journal completion has retired the handle; range drains
        // still observe these pages in the writeback index until finish_pages.
        let _mapping = unsafe { self.invalidate_lock.write() };
        let mut retry = BTreeMap::new();
        if failed || rv.is_err() {
            let first = if rv.is_ok() { submitted } else { 0 };
            for &(idx, start, len) in &plan[first..] {
                *retry.entry(idx).or_insert(0u8) |= self.dirty_mask(start, start + len as u64);
            }
        }
        self.finish_pages(&idxs, retry);
        #[cfg(feature = "debug-fsync-latency")]
        crate::fsync_latency::report(b"writeback", writeback_started_ns, idxs.len() as u64);
        if failed { Err(()) } else { rv.map_err(|_| ()) }
    }

    fn finish_pages(&self, pages: &[(u64,u8)], retry: BTreeMap<u64,u8>) {
        let mut redirtied = 0u64;
        if !retry.is_empty() {
            let mut d = self.dirty.lock();
            for (idx, mask) in retry {
                let bits = d.entry(idx).or_insert(0);
                if *bits == 0 { redirtied += 1; }
                *bits |= mask;
            }
        }
        finish_writeback(&mut self.writeback.lock(), pages);
        self.writeback_wait.wake_all();
        vfs::memory_accounting::account_file_cache_writeback_complete(pages.len() as u64, redirtied);
    }
}

#[cfg(test)]
mod tests {
    use alloc::sync::Arc;
    use core::sync::atomic::Ordering;
    use super::{Ext4FrameStore, PG};

    fn store() -> Arc<Ext4FrameStore> {
        use block::{BlockDevice, BlockOp, BlockRequest, MemDisk};
        let image = include_bytes!("../../../tests/mini-j.img");
        let dev = MemDisk::<sync::TaskList>::new(512, image.len() as u64 / 512);
        dev.submit_sync(&mut BlockRequest { op: BlockOp::Write, start_block: 0,
            len_blocks: image.len() as u32 / 512, buffer: image.to_vec(), ..Default::default() }).unwrap();
        let state = crate::rootfs::RootfsState::new(Arc::new(crate::Mount::open(dev).unwrap()));
        Ext4FrameStore::new(state, 2, 0, 0).0
    }

    #[test]
    fn overlapping_writebacks_hold_state_until_the_last_completion() {
        let store = store();
        let off = 7 * PG as u64;
        let block = u64::from(store.st.mount.sb.block_size);
        store.mark_dirty(7, 0b11);
        let first = store.take_dirty_window(off, off + block);
        assert_eq!(store.dirty.lock().get(&7), Some(&0b10));
        let second = store.take_dirty_window(off + block, off + 2 * block);
        assert!(store.dirty.lock().is_empty());
        store.finish_pages(&first, Default::default());
        assert_eq!(store.writeback.lock().get(&7), Some(&1));
        store.finish_pages(&second, Default::default());
        assert!(store.writeback.lock().is_empty());
    }

    #[test]
    fn repeated_writes_publish_inode_dirt_only_on_the_clean_to_dirty_transition() {
        let store = store();
        store.mark_dirty(7, 0b01);
        store.mark_dirty(7, 0b10);
        store.mark_dirty(7, 0b11);
        assert_eq!(store.dirty_inode_publications.load(Ordering::Relaxed), 1);
        let pages = store.take_dirty_window(7 * PG as u64, 8 * PG as u64);
        store.finish_pages(&pages, Default::default());
        store.mark_dirty(7, 0b01);
        assert_eq!(store.dirty_inode_publications.load(Ordering::Relaxed), 2);
        let pages = store.take_dirty_window(7 * PG as u64, 8 * PG as u64);
        store.finish_pages(&pages, Default::default());
    }

    #[test]
    fn completion_preserves_retry_and_other_writeback_state() {
        let store = store();
        let weak = Arc::downgrade(&store);
        store.mark_dirty(7, 1);
        let first = store.begin_writeback().unwrap();
        let pages = store.take_dirty_window(7 * PG as u64, 8 * PG as u64);
        let second = store.begin_writeback().unwrap();
        store.mark_dirty(7, 1);
        let retry = store.take_dirty_window(7 * PG as u64, 8 * PG as u64);
        store.finish_pages(&pages, Default::default());
        drop(first);
        assert_eq!(store.active_writebacks.load(Ordering::Acquire), 1);
        store.finish_pages(&retry, [(7, 1)].into_iter().collect());
        drop(second);
        assert!(!store.dirty.lock().is_empty(), "failed pages retain retry state");
        let last = store.begin_writeback().unwrap();
        let pages = store.take_dirty_window(7 * PG as u64, 8 * PG as u64);
        store.finish_pages(&pages, Default::default());
        drop(last);
        assert_eq!(store.active_writebacks.load(Ordering::Acquire), 0);
        drop(store);
        assert!(weak.upgrade().is_none(), "clean store has no private ownership cycle");
    }

}
