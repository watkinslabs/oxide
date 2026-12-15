use alloc::sync::Arc;

use super::{remove_cache_page, Ext4FrameStore};

pub(super) fn register_reclaim_store(_s: &Arc<Ext4FrameStore>) {
    let _ = pmm::shrinker::register_shrinker(pmm::shrinker::Shrinker {
        class: pmm::shrinker::ShrinkerClass::LruBacked,
        count_objects: count_clean_pages,
        scan_objects: scan_clean_pages,
    });
}

fn count_clean_pages() -> usize {
    pmm::setup::reclaim_snapshot().map_or(0, |s| s.inactive_file as usize)
}

fn scan_clean_pages(target: usize) -> usize {
    let mut released = 0usize;
    // The inactive LRU can contain mapped/dirty pages whose state changed
    // after the advisory count. Bound attempts so a refused oldest folio is
    // put back once, never selected forever by an unbounded caller.
    let mut attempts = count_clean_pages().min(target);
    while released < target && attempts != 0 {
        attempts -= 1;
        let isolated = match pmm::setup::isolate_inactive_file_lru() {
            Ok(Some(isolated)) => isolated,
            Ok(None) | Err(_) => break,
        };
        let pa = isolated.pfn().0 * hal::PAGE_SIZE_BYTES;
        let owner = pmm::setup::file_owner_and_index_for_pa(pa);
        let cgid = pmm::setup::memcg_for_pa(pa);
        if owner.is_some_and(|(owner, idx)| owner.reclaim_clean_page(pa, idx)) {
            // SAFETY: the exact mapping owner removed this page-cache edge;
            // the cloned owner above keeps callback storage alive across detach.
            unsafe { pmm::setup::clear_file_rmap_for_pa(pa); }
            pmm::kassert!(pmm::setup::release_isolated_lru(isolated).is_ok(), "file reclaim release lru invariant");
            // SAFETY: cache entry and its sole object reference were removed;
            // mapcount was proven zero under the page lock.
            unsafe { pmm::setup::dec_object_ref_and_maybe_free_frame(pa); }
            cgroup::uncharge_memory(cgid, cgroup::MemoryKind::File, hal::PAGE_SIZE_BYTES);
            released += 1;
        } else {
            let _ = pmm::setup::putback_isolated_lru(isolated);
        }
    }
    released
}

impl vmm::FileCacheOwner for Ext4FrameStore {
    fn reclaim_clean_page(&self, pa: u64, idx: u64) -> bool {
        // Filesystem mutation takes invalidate_lock before it takes a page
        // lock.  Reclaim must use the same order before it asks the file-rmap
        // layer to tear down mapped PTEs; taking the page lock first creates a
        // page-lock -> mmap-lock inversion against truncate/writeback.  This
        // is exclusive: a concurrent read fault could otherwise refault the
        // just-unmapped page between the PTE teardown and cache removal.
        let _invalidate = unsafe { self.invalidate_lock.write() };
        if !pmm::setup::try_lock_page(pa) { return false; }
        let result = self.reclaim_clean_page_locked(pa, idx);
        let _ = pmm::setup::unlock_page(pa);
        result
    }
}

impl Ext4FrameStore {
    fn reclaim_clean_page_locked(&self, pa: u64, idx: u64) -> bool {
        if pmm::setup::frame_mapcount(pa) != 0 {
            let Some(rmap) = self.rmap.lock().upgrade() else { return false; };
            rmap.unmap_truncate_range(idx, idx.saturating_add(1));
            if pmm::setup::frame_mapcount(pa) != 0 { return false; }
        }
        let mut pages = self.pages.lock();
        if pages.get(&idx).map(|page| page.pa) != Some(pa)
            || self.dirty.lock().contains_key(&idx)
            || self.writeback.lock().contains_key(&idx)
        { return false; }
        remove_cache_page(&mut pages, idx);
        let resident_pages = pages.len();
        self.release_resident_cache_if_empty_locked(resident_pages == 0);
        drop(pages);
        let mut shadows = self.shadows.lock();
        shadows.insert(idx, pmm::reclaim::workingset_eviction());
        super::trim_shadows(&mut shadows, resident_pages);
        #[cfg(feature = "debug-fillverify")]
        self.sums.lock().remove(&idx);
        vfs::memory_accounting::account_file_cache_remove(1);
        true
    }
}

/// Write back one canonical inode mapping for `auto_da_alloc`. The VFS inode
/// cache and its dirty-inode pin are the only lifetime/index owners.
/// # C: O(log N_ino + N_dirty)
pub(crate) fn writeback_inode(st: &crate::rootfs::RootfsState, ino: u32) -> Result<(), ()> {
    let Some(sb) = st.i_sb() else { return Err(()); };
    let Some(inode) = sb.ilookup(crate::rootfs::ext4_wrap_ino(ino)) else { return Ok(()); };
    inode.i_mapping().map_or(Ok(()), |mapping| mapping.writeback())
}

impl Ext4FrameStore {
    /// Publish allocation and layout flags from the inode image changed by
    /// this mapping. The VFS inode cache remains the sole identity index.
    /// # C: O(log N_ino)
    pub(crate) fn publish_blocks(&self, sectors: u64) {
        let Some(sb) = self.st.i_sb() else { return };
        if let Some(inode) = sb.ilookup(crate::rootfs::ext4_wrap_ino(self.ino)) {
            inode.set_blocks(sectors);
            if let (Some(data), Ok(raw)) = (
                inode.private::<crate::rootfs::inode::Ext4FileData>(),
                self.st.mount.read_inode(self.ino),
            ) {
                data.raw_flags.store(raw.i_flags, core::sync::atomic::Ordering::Release);
            }
        }
    }

    /// Logical EOF which data writeback must publish independently of the
    /// complete filesystem blocks written for page-cache tail zeroing.
    /// # C: O(1)
    pub(crate) fn writeback_size(&self) -> u64 {
        self.size.load(core::sync::atomic::Ordering::Acquire)
    }

    pub(super) fn mark_dirty(&self, idx: u64, mask: u8) {
        #[cfg(feature = "debug-fillverify")]
        self.sums.lock().remove(&idx); // DIAG: page may legitimately change now
        let first = {
            let mut dirty = self.dirty.lock();
            let bits = dirty.entry(idx).or_insert(0);
            let first = *bits == 0;
            *bits |= mask;
            first
        };
        if first {
            vfs::memory_accounting::account_file_cache_dirty(1);
            #[cfg(test)]
            self.dirty_inode_publications.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
            if let Some(sb) = self.st.i_sb() {
                sb.mark_inode_dirty(crate::rootfs::ext4_wrap_ino(self.ino),
                    vfs::inode::I_DIRTY_PAGES);
            }
        }
    }

}
