// Terminal frame-store release and its cache-accounting transition.

use core::sync::atomic::Ordering;

use super::Ext4FrameStore;

impl Ext4FrameStore {
    /// Linux final-inode page-cache teardown: reject later writeback, wait for
    /// already-running writeback, then discard every resident/dirty page while
    /// the orphan still owns its blocks.  `ext4_evict_inode` calls this before
    /// truncating and freeing the inode slot. # C: O(N_pages + active I/O)
    pub(crate) fn discard_for_eviction(&self) -> vfs::KResult<()> {
        self.evicting.store(true, Ordering::Release);
        // SAFETY: eviction runs in process context after it has closed new
        // writeback admission and holds no page-cache lock across the wait.
        let _ = unsafe { sched::live::wait_event_uninterruptible(&self.writeback_wait,
            || self.active_writebacks.load(Ordering::Acquire) == 0) };
        let _ = unsafe { sched::live::wait_event_uninterruptible(&self.fill_wait,
            || self.active_fills.load(Ordering::Acquire) == 0) };
        // SAFETY: the orphan has no user references. Wait for writers which
        // sampled its old mapping before final eviction.
        let _mapping = unsafe { self.invalidate_lock.write() };
        self.invalidate_range_checked(0, u64::MAX)?;
        Ok(())
    }
}

impl Drop for Ext4FrameStore {
    /// Flush then release every inode-owned resident frame. # C: O(N_pages)
    fn drop(&mut self) {
        // End the helper/inode construction convergence index with the same
        // lifetime as the canonical mapping. Pointer comparison is required:
        // Weak::upgrade can fail while this destructor is running, allowing a
        // new store with the same on-disk key to be installed concurrently.
        let me = self.me.lock().clone();
        self.st.retire_frame_store(self.ino, self.generation, &me);
        // A final drop is guaranteed clean and writes nothing. VFS pins the
        // owning inode on its dirty-inode list until mapping writeback clears
        // `I_DIRTY_PAGES`; the store has no private lifetime owner.
        debug_assert!(self.evicting.load(Ordering::Acquire) || self.dirty.lock().is_empty(),
            "a dirty frame store must be pinned, so it cannot reach its final drop");
        let g = self.pages.lock();
        for (_idx, page) in g.iter() {
            pmm::kassert!(pmm::setup::unpublish_file_cache_page(page.pa),
                "final file cache publication retirement invariant");
            // SAFETY: final store destruction owns every remaining cache edge.
            unsafe { pmm::setup::clear_file_rmap_for_pa(page.pa); }
            // SAFETY: each frame's remaining object reference belongs to this store.
            unsafe { pmm::setup::dec_object_ref_and_maybe_free_frame(page.pa); }
            cgroup::uncharge_memory(page.cgid, cgroup::MemoryKind::File, hal::PAGE_SIZE_BYTES);
        }
        vfs::memory_accounting::account_file_cache_remove(g.len() as u64);
    }
}
