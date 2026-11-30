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
    fn drop(&mut self) {
        self.store.finish_writeback();
        self.store.unpin_if_clean();
    }
}

#[inline(never)]
fn start_writeback(dirty: &mut BTreeMap<u64,u8>, writeback: &mut BTreeMap<u64, u32>, idxs: Vec<(u64,u8)>) -> Vec<(u64,u8)> {
    for (idx, _) in &idxs {
        dirty.remove(idx);
        *writeback.entry(*idx).or_insert(0) += 1;
    }
    idxs
}

fn finish_writeback(writeback: &mut BTreeMap<u64, u32>, idxs: &[(u64,u8)]) {
    for (idx, _) in idxs {
        let Some(count) = writeback.get_mut(idx) else { continue };
        *count -= 1;
        if *count == 0 { writeback.remove(idx); }
    }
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

    /// Flush dirty frames (whole file) to disk via `Mount::write_at`
    /// (journaled), clamped to i_size. `fsync`/`msync`/inode-drop driver.
    /// # C: O(N_dirty)
    pub(crate) fn writeback(&self) -> Result<(), ()> {
        // SAFETY: writeback may replace and free extent leaves; wait for all
        // readers of the old inode root before starting a transaction.
        let _invalidate = unsafe { self.invalidate_lock.write() };
        self.writeback_locked()
    }

    pub(crate) fn writeback_locked(&self) -> Result<(), ()> {
        let Some(_active) = self.begin_writeback() else { return Ok(()); };
        self.writeback_idxs(self.take_dirty_all())
    }

    /// Range-limited flush (`sync_file_range` / range `fsync`): flush only
    /// dirty pages intersecting `[start, end)` (`end == u64::MAX` = to EOF).
    /// Pages outside the window stay dirty. # C: O(N_dirty in range)
    pub(crate) fn writeback_range(&self, start: u64, end: u64) -> Result<(), ()> {
        // SAFETY: callers enter without a mapping lock; extent mutation can sleep.
        let _invalidate = unsafe { self.invalidate_lock.write() };
        self.writeback_range_locked(start, end)
    }

    pub(crate) fn writeback_range_locked(&self, start: u64, end: u64) -> Result<(), ()> {
        let Some(_active) = self.begin_writeback() else { return Ok(()); };
        let lo = start / PG as u64;
        let hi = if end == u64::MAX { u64::MAX } else { (end + PG as u64 - 1) / PG as u64 };
        self.writeback_idxs(self.take_dirty_range(lo, hi))
    }

    /// With buffered dirtying excluded, drain all claimed writeback and retry
    /// any dirtied or failed pages that another writer returned to the store.
    pub(crate) fn writeback_and_wait(&self) -> Result<(), ()> {
        loop {
            self.writeback_locked()?;
            // SAFETY: waiters hold no frame, transaction or page-table locks.
            let _ = unsafe { sched::live::wait_event_uninterruptible(&self.writeback_wait,
                || self.active_writebacks.load(Ordering::Acquire) == 0) };
            if self.dirty.lock().is_empty() { return Ok(()); }
        }
    }

    fn take_dirty_all(&self) -> Vec<(u64,u8)> {
        let mut d = self.dirty.lock();
        let mut writeback = self.writeback.lock();
        let pages = d.iter().map(|(&i,&mask)| (i,mask)).collect();
        let pages = start_writeback(&mut d, &mut writeback, pages);
        if !pages.is_empty() { vfs::memory_accounting::account_file_cache_writeback_begin(pages.len() as u64); }
        pages
    }

    fn take_dirty_range(&self, lo: u64, hi: u64) -> Vec<(u64,u8)> {
        let mut d = self.dirty.lock();
        let hit: Vec<(u64,u8)> = d.range(lo..hi).map(|(&i,&mask)| (i,mask)).collect();
        let mut writeback = self.writeback.lock();
        let hit = start_writeback(&mut d, &mut writeback, hit);
        if !hit.is_empty() { vfs::memory_accounting::account_file_cache_writeback_begin(hit.len() as u64); }
        hit
    }

    /// Flush the given (already-cleared) dirty page indices to disk. Block I/O
    /// runs WITHOUT the `pages` lock held. Preparation failures return claimed
    /// pages to dirty ownership; failed submissions retain their retry granules.
    #[inline(never)]
    fn writeback_idxs(&self, idxs: Vec<(u64,u8)>) -> Result<(), ()> {
        if idxs.is_empty() { return Ok(()); }
        #[cfg(feature = "debug-faultcost")]
        let _src = crate::WriteSource::data_writeback();
        #[cfg(feature = "debug-fsync-latency")]
        let writeback_started_ns = crate::fsync_latency::now_ns();
        // Clamp to the authoritative in-memory size (a buffered write grows this
        // before the on-disk i_size), but never below the on-disk size — so a
        // store that predates any buffered write still flushes its full extent.
        let disk = match self.st.mount.read_inode(self.ino) {
            Ok(inode) => inode.size,
            Err(error) => {
                // The dirty tags have already moved into writeback ownership.
                // An unknown disk size cannot complete those pages: return all
                // original granules to the same retry owner before retiring I/O.
                self.finish_pages(&idxs, idxs.iter().copied().collect());
                crate::rootfs::fserror::report(&self.st, error);
                return Err(());
            }
        };
        let size = self.size.load(Ordering::Acquire).max(disk);
        // Plan under the lock: (idx, page_start, len). No I/O here.
        let mut plan: Vec<(u64, u64, usize)> = Vec::new();
        {
            let g = self.pages.lock();
            for (idx, mask) in &idxs {
                if g.contains_key(idx) {
                    let page_start = *idx * PG as u64;
                    if page_start >= size { continue; }
                    let len = ((size - page_start) as usize).min(PG);
                    let granule = (self.st.mount.sb.block_size as usize).min(PG);
                    let mut sub = 0;
                    while sub < len {
                        if mask & (1 << (sub / granule)) == 0 { sub += granule; continue; }
                        let start = sub;
                        sub += granule;
                        while sub < len && mask & (1 << (sub / granule)) != 0 { sub += granule; }
                        plan.push((*idx, page_start + start as u64, sub.min(len) - start));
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
        let rv = self.st.mount.run_journaled_deferred(|m| {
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
                    let conversion = crate::extent_rw::delalloc::Conversion::new(m, self);
                    if let Err(_error) = m.write_at_joined(self.ino, page_start, &cluster, &conversion) {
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
        vfs::memory_accounting::account_file_cache_writeback_complete(pages.len() as u64, redirtied);
    }
}

#[cfg(test)]
mod tests {
    use alloc::collections::BTreeMap;
    use alloc::vec;

    use super::{finish_writeback, start_writeback};

    #[test]
    fn overlapping_writebacks_hold_state_until_the_last_completion() {
        let mut dirty = BTreeMap::from([(7,1)]);
        let mut writeback = BTreeMap::new();
        let first = start_writeback(&mut dirty, &mut writeback, vec![(7,1)]);
        dirty.insert(7,1);
        let second = start_writeback(&mut dirty, &mut writeback, vec![(7,1)]);

        finish_writeback(&mut writeback, &first);
        assert_eq!(writeback.get(&7), Some(&1));
        finish_writeback(&mut writeback, &second);
        assert!(!writeback.contains_key(&7));
    }

    #[test]
    fn completion_releases_clean_pin_but_preserves_retry_and_other_writeback() {
        use alloc::sync::Arc;
        use block::{BlockDevice, BlockOp, BlockRequest, MemDisk};
        use super::Ext4FrameStore;
        let image = include_bytes!("../../../tests/mini-j.img");
        let dev = MemDisk::<sync::TaskList>::new(512, image.len() as u64 / 512);
        dev.submit_sync(&mut BlockRequest { op: BlockOp::Write, start_block: 0,
            len_blocks: image.len() as u32 / 512, buffer: image.to_vec(), ..Default::default() }).unwrap();
        let state = crate::rootfs::RootfsState::new(Arc::new(crate::Mount::open(dev).unwrap()));
        let store = Ext4FrameStore::new(state, 2, 0);
        let weak = Arc::downgrade(&store);
        store.mark_dirty(7, 1);
        let first = store.begin_writeback().unwrap();
        let pages = store.take_dirty_all();
        let second = store.begin_writeback().unwrap();
        store.mark_dirty(7, 1);
        let retry = store.take_dirty_all();
        store.finish_pages(&pages, Default::default());
        drop(first);
        assert!(store.pin.lock().is_some(), "other writeback retains resource ownership");
        store.finish_pages(&retry, [(7, 1)].into_iter().collect());
        drop(second);
        assert!(store.pin.lock().is_some(), "failed pages retain retry ownership");
        let last = store.begin_writeback().unwrap();
        let pages = store.take_dirty_all();
        store.finish_pages(&pages, Default::default());
        drop(last);
        assert!(store.pin.lock().is_none(), "completion releases clean self-pin without journal dispatch");
        drop(store);
        assert!(weak.upgrade().is_none(), "no clean store cycle survives completion");
    }

}
