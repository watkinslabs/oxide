use alloc::vec::Vec;
use core::sync::atomic::Ordering;
use crate::jbd2::StagedBlock;
use super::super::{JournalHandle, Mount, MountError};
use super::ctx_id;
use super::super::io::read_byte_range;
use super::metadata::publish_metadata;

#[cfg(any(test, target_os = "oxide-kernel"))]
struct MetadataPrefetchJob {
    mount: alloc::sync::Weak<Mount>,
    first_lba: u64,
    blocks: u32,
}

#[cfg(any(test, target_os = "oxide-kernel"))]
impl MetadataPrefetchJob {
    fn new(mount: &Mount, first_lba: u64, blocks: u32) -> Option<Self> {
        let owner = mount.self_ref.lock();
        if owner.strong_count() == 0 { return None; }
        Some(Self { mount: owner.clone(), first_lba, blocks })
    }

    fn run(self) {
        if let Some(mount) = self.mount.upgrade() {
            mount.finish_metadata_prefetch(self.first_lba, self.blocks);
        }
    }
}

#[cfg(target_os = "oxide-kernel")]
fn run_metadata_prefetch(raw: usize) {
    // SAFETY: the accepted work item owns the box until this callback takes it.
    let job = unsafe { alloc::boxed::Box::from_raw(raw as *mut MetadataPrefetchJob) };
    job.run();
}

impl Mount {
    /// Queue an inode-table window for cache warming. Only an executing worker
    /// pins the mount. A refused request completes on the caller's borrowed mount.
    /// # C: O(1) enqueue + O(window) worker I/O
    pub(crate) fn prefetch_metadata_blocks_async(&self, first_lba: u64, blocks: u32) {
        if blocks == 0 || !self.state.lock().metadata_prefetches.insert(first_lba) { return; }
        #[cfg(target_os = "oxide-kernel")]
        if let Some(job) = MetadataPrefetchJob::new(self, first_lba, blocks) {
            let raw = alloc::boxed::Box::into_raw(alloc::boxed::Box::new(job));
            if sched::live::workqueue::queue_work(run_metadata_prefetch, raw as usize) { return; }
            // SAFETY: queue_work refused this job, so the producer still owns the box.
            drop(unsafe { alloc::boxed::Box::from_raw(raw) });
        }
        self.finish_metadata_prefetch(first_lba, blocks);
    }

    fn finish_metadata_prefetch(&self, first_lba: u64, blocks: u32) {
        let _ = self.prefetch_metadata_blocks(first_lba, blocks);
        self.state.lock().metadata_prefetches.remove(&first_lba);
    }

    /// Warm a contiguous inode-table window into the canonical metadata cache.
    /// The read is one owned block-device operation, while publication remains
    /// per filesystem block so ordinary metadata readers and invalidation use
    /// the same source of truth. # C: O(window) cache publication + 1 I/O
    pub(crate) fn prefetch_metadata_blocks(&self, first_lba: u64, blocks: u32)
        -> Result<(), MountError>
    {
        if blocks == 0 { return Ok(()); }
        let bs = self.sb.block_size as u64;
        let epoch = self.state.lock().metadata_epoch;
        let bytes = read_byte_range(&*self.dev, first_lba * bs, blocks as usize * bs as usize)?;
        if bytes.len() != blocks as usize * bs as usize { return Err(MountError::BlockIo); }
        let mut state = self.state.lock();
        if state.metadata_epoch != epoch { return Ok(()); }
        for i in 0..blocks as u64 {
            let start = i as usize * bs as usize;
            let end = start + bs as usize;
            if state.metadata_image(first_lba + i).is_some() || state.metadata_pinned(first_lba + i) { continue; }
            publish_metadata(&mut state, first_lba + i,
                             alloc::sync::Arc::new(bytes[start..end].to_vec()));
        }
        Ok(())
    }

    /// Join the running metadata transaction. Nested callers share its dirty
    /// buffers; an operation error does not restore already-published bytes.
    /// Callers prepare mutations before publication and reclaim their own
    /// unlinked resources on failure. Immediate mode seals the transaction at
    /// the outer boundary, including completed work preceding a later error.
    /// # C: O(N dirty blocks) commit; O(1) nested admission
    pub fn run_journaled<R, F>(&self, f: F) -> Result<R, MountError>
    where F: FnOnce(&Self) -> Result<R, MountError>
    {
        if self.batch_is_running() { return self.run_batch_handle(f); }
        self.txn_acquire();
        let r = self.check_journal_writable().and_then(|()| self.run_immediate(f));
        self.txn_release();
        r
    }

    /// Run a metadata transaction whose durable journal commit is returned to
    /// the caller, while home-block checkpointing remains with the background
    /// checkpoint owner. Create operations use this Linux-shaped boundary so
    /// VFS inode locks do not cover unrelated home writeback. # C: O(N staged) journal I/O
    pub(crate) fn run_journaled_deferred<R, F>(&self, f: F) -> Result<R, MountError>
    where F: FnOnce(&Self) -> Result<R, MountError>
    {
        if self.batch_is_running() { return self.run_batch_handle(f); }
        self.txn_acquire();
        let r = self.check_journal_writable().and_then(|()| self.run_journaled_inner(f, |m, blocks| m.commit_metadata_deferred(blocks)));
        self.txn_release();
        r
    }

    fn batch_is_running(&self) -> bool {
        let s = self.state.lock();
        s.batch && s.running_buffers.is_some()
    }

    /// Run one handle in the running batch. Nested users retain the same
    /// handle while the transaction gate is released for the operation body;
    /// metadata-buffer ownership serializes each Linux buffer-head equivalent.
    /// # C: O(1) admission/finalization + F
    fn run_batch_handle<R, F>(&self, f: F) -> Result<R, MountError>
    where F: FnOnce(&Self) -> Result<R, MountError>
    {
        let me = ctx_id();
        loop {
            self.txn_acquire();
            let admitted = {
                let state = self.state.lock();
                !state.sealing_handles || state.handles.contains_key(&me)
            };
            if admitted { break; }
            self.txn_release();
            // SAFETY: top-level admission waits with the transaction gate released.
            unsafe { sched::live::wait_event_uninterruptible(&self.batch_wait,
                || !self.state.lock().sealing_handles); }
        }
        if let Err(e) = self.check_journal_writable() { self.txn_release(); return Err(e); }
        if !self.batch_is_running() {
            let r = self.run_immediate(f);
            self.txn_release();
            return r;
        }
        self.journal_handle_start();
        // Linux journal handles do not hold a superblock-wide mutex while
        // unrelated inode work runs. The handle remains registered, while
        // metadata_write() owns individual buffers through publication.
        self.txn_release();
        let r = f(self);
        self.txn_acquire();
        self.journal_handle_stop();
        let result = r;
        self.txn_release();
        self.batch_wait.wake_all();
        if result.is_ok() { self.maybe_commit_batch()?; }
        result
    }

    pub(crate) fn current_handle(&self) -> bool {
        let id = ctx_id();
        let state = self.state.lock();
        state.handles.contains_key(&id) || (!state.batch && state.running_buffers.is_some()
            && self.txn_owner.load(::core::sync::atomic::Ordering::Acquire) == id)
    }

    /// Try to claim the transaction gate, retaining same-context reentrancy.
    /// # C: O(1)
    fn try_txn_acquire(&self, me: u64) -> bool {
        use ::core::sync::atomic::Ordering;
        if self.txn_owner.load(Ordering::Acquire) == me {
            self.txn_depth.fetch_add(1, Ordering::Relaxed);
            return true;
        }
        if self.txn_owner.compare_exchange(0, me, Ordering::AcqRel, Ordering::Relaxed).is_err() {
            return false;
        }
        self.txn_depth.store(1, Ordering::Relaxed);
        true
    }

    /// Try the transaction gate for an asynchronous owner without sleeping.
    /// # C: O(1)
    pub(crate) fn try_txn_acquire_current(&self) -> bool {
        self.try_txn_acquire(ctx_id())
    }

    /// Reentrant transaction-gate acquire keyed on `ctx_id()`. A contender
    /// publishes on the mount's wait queue, rechecks the atomic claim, then
    /// sleeps until the releasing owner wakes it.
    /// # Ctx: process
    /// # Sleeps: yes on contention
    /// # C: O(1) admission; one waiter wake on contention
    pub(crate) fn txn_acquire(&self) {
        let me = ctx_id();
        if self.try_txn_acquire(me) { return; }
        // SAFETY: this process-context waiter holds neither the transaction
        // gate nor the state lock; release publishes owner=0 before wake_one.
        let _ = unsafe {
            sched::live::wait_event_uninterruptible(&self.txn_wait, || self.try_txn_acquire(me))
        };
    }

    /// Release one level of the transaction gate; frees it at depth 0.
    /// # C: O(1)
    pub(crate) fn txn_release(&self) {
        use ::core::sync::atomic::Ordering;
        if self.txn_depth.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.txn_owner.store(0, Ordering::Release);
            // This is an exclusive mutex-like gate. Waking every waiter makes
            // all contenders race the same CAS and turns each release into an
            // O(waiters) scheduler event; one waiter is enough and preserves
            // the wait_event predicate/recheck contract.
            self.txn_wait.wake_one();
        }
    }

    /// Retain one nested handle user and maintain the O(1) running-handle count.
    /// `handles` removes an entry exactly when its last user retires, so a
    /// newly inserted context is the one transition that increments it.
    /// # C: O(log N) map admission + O(1) count update
    pub(in crate::mount) fn journal_handle_start(&self) {
        let id = crate::mount::core::ctx_id();
        let mut s = self.state.lock();
        if !s.handles.contains_key(&id) { s.active_handles += 1; }
        s.handles.entry(id)
            .or_insert_with(|| JournalHandle { depth: 0 }).depth += 1;
    }

    fn run_immediate<R>(&self, f: impl FnOnce(&Self) -> Result<R, MountError>) -> Result<R, MountError> {
        let outer = self.state.lock().running_buffers.is_none();
        let result = self.run_journaled_inner(f, |m, blocks| m.commit_metadata_deferred(blocks));
        if outer { self.checkpoint_pending()?; }
        result
    }

    pub(crate) fn run_journaled_inner<R, F>(&self, f: F,
        publish: impl FnOnce(&Self, Vec<StagedBlock>) -> Result<u32, MountError>) -> Result<R, MountError>
    where F: FnOnce(&Self) -> Result<R, MountError>
    {
        let (already_open, batch) = { let s = self.state.lock(); (s.running_buffers.is_some(), s.batch) };
        if already_open {
            if !batch { return f(self); }
            self.journal_handle_start();
            let r = f(self);
            match r {
                Ok(v) => { self.journal_handle_stop(); self.maybe_commit_batch()?; Ok(v) }
                Err(e) => { self.journal_handle_stop(); Err(e) }
            }
        } else {
            self.state.lock().running_buffers = Some(alloc::collections::BTreeSet::new());
            let operation = f(self);
            let publication: Result<(), MountError> = (|| {
                let staged = self.snapshot_running_metadata()?;
                if !staged.is_empty() || !self.state.lock().running_forgets.is_empty() {
                    publish(self, staged.clone())?;
                    let mut state = self.state.lock();
                    state.committed_generation = state.running_generation;
                    state.running_generation = 0;
                    drop(state);
                    self.retire_committed_frees()?;
                }
                Ok(())
            })();
            if let Err(error) = publication {
                // Published current bytes have no clean-home guarantee after
                // a failed stop. Retain their existing transaction ownership.
                if !self.journal_aborted.load(Ordering::Acquire) {
                    self.filesystem_error(error, crate::mount::ErrorPhase::Journal, crate::mount::ErrorDisposition::Abort);
                }
            } else { self.state.lock().finish_running_metadata(false); }
            self.refresh_cached_meta();
            match (operation, publication) {
                (Err(original), Err(MountError::JournalAborted)) => Err(original),
                (_, Err(error)) => Err(error),
                (operation, Ok(())) => operation,
            }
        }
    }

    /// Join the current batch with a nested handle reference, without re-entering the
    /// transaction gate or asking the batch owner to consider a commit. The
    /// caller must already own the outer transaction; this is the Linux-shaped
    /// equivalent of a helper receiving the caller's existing journal handle.
    /// # C: O(1) handle retention + F
    pub(crate) fn run_journaled_joined<R, F>(&self, f: F) -> Result<R, MountError>
    where F: FnOnce(&Self) -> Result<R, MountError>
    {
        if !self.batch_is_running() { return f(self); }
        self.journal_handle_start();
        match f(self) {
            Ok(v) => { self.journal_handle_stop(); Ok(v) }
            Err(e) => { self.journal_handle_stop(); Err(e) }
        }
    }

    /// Run a top-level create op with `creating` set (which defers the
    /// size-triggered batch commit until AFTER the transaction gate is released:
    /// the batch commit's `dev.flush` SLEEPS on the virtio completion, and
    /// yielding I/O while the gate is held livelocks a spinning contender). The
    /// gate is now taken inside `run_journaled` for EVERY mutator, so creates no
    /// longer need a separate lock; the commit still drains the running_buffers atomically
    /// under `state.lock`, so ordering is preserved.
    /// # C: same as the inner op + amortized O(1) deferred commit
    pub(crate) fn create_op<R, F>(&self, f: F) -> Result<R, MountError>
    where F: FnOnce(&Self) -> Result<R, MountError>
    {
        let r = {
            self.creating.store(true, ::core::sync::atomic::Ordering::Release);
            let r = self.run_journaled_deferred(f);
            self.creating.store(false, ::core::sync::atomic::Ordering::Release);
            r
        };
        let v = match r {
            Ok(v) => v,
            Err(e) => {
                self.refresh_cached_meta();
                return Err(e);
            }
        };
        self.maybe_commit_batch()?;
        Ok(v)
    }

    /// Drop allocator summaries after a failed operation restores the
    /// canonical current metadata image. # C: O(1)
    pub(crate) fn refresh_cached_meta(&self) {
        // A failed batched operation may have restored bitmap bytes in the
        // current metadata image after the allocator published a cache entry. Drop all bitmap
        // snapshots so the next group scan revalidates against that view.
        let mut s = self.state.lock();
        s.block_bitmap_cache.clear();
        s.group_free_order.clear();
        s.group_free_order_index.clear();
        s.group_avg_fragment_order.clear();
        s.group_avg_fragment_index.clear();
    }

    /// Existing callers need no intermediate flush: `metadata_write` publishes
    /// current bytes into the canonical metadata entry before returning.
    /// # C: O(1)
    pub fn flush_pending_tx(&self) -> Result<(), MountError> { Ok(()) }

    pub(crate) fn mark_inode_dirty(&self, ino: u32, datasync: bool) {
        let mut s = self.state.lock();
        let tid = s.running_generation;
        if tid == 0 { return; }
        let e = s.inode_generations.entry(ino).or_insert((0, 0));
        e.0 = e.0.max(tid);
        if datasync { e.1 = e.1.max(tid); }
    }

    pub(crate) fn inode_sync_needed(&self, ino: u32, datasync: bool) -> bool {
        let s = self.state.lock();
        let tid = s.inode_generations.get(&ino).map_or(0, |p| if datasync { p.1 } else { p.0 });
        tid != 0 && tid > s.committed_generation
    }

    pub(crate) fn mark_generation_barriered(&self, generation: u64) {
        let mut s = self.state.lock();
        if generation > s.barrier_generation { s.barrier_generation = generation; }
    }

    /// Read `len` bytes starting at `byte_off` from the canonical current
    /// metadata images, including running and committed versions. Use this
    /// in metadata read paths inside a `run_journaled` scope so
    /// staged-but-uncommitted writes are visible.
    /// # C: O(N affected fs blocks)
    #[inline(never)]
    pub fn read_meta_byte_range(&self, byte_off: u64, len: usize) -> Result<Vec<u8>, MountError> {
        if len == 0 { return Ok(Vec::new()); }
        let bs = self.sb.block_size as u64;
        let first_blk = byte_off / bs;
        let last_byte = byte_off.saturating_add(len as u64);
        let last_blk_excl = (last_byte + bs - 1) / bs;
        let n_blocks = (last_blk_excl - first_blk) as u32;
        let inner_off = (byte_off - first_blk * bs) as usize;
        // Assemble the requested range directly.  The previous implementation
        // first built a complete block-aligned buffer and then cloned the
        // requested slice, doubling transient metadata allocation during
        // mount and bitmap reads.  Linux's buffer-cache readers copy only the
        // bytes requested by the caller; keep the same canonical metadata source
        // while avoiding that second temporary allocation.
        //
        // The per-block read is the SHARED one for the same reason: an inode
        // read wants 256 bytes out of a 4 KiB block, and taking an owned copy
        // of the block first made every inode read allocate and copy the whole
        // block to throw all but the slot away.
        let mut out = Vec::with_capacity(len);
        for i in 0..n_blocks as u64 {
            let block = self.read_metadata_block_shared(first_blk + i)?;
            let start = if i == 0 { inner_off } else { 0 };
            let end = core::cmp::min(bs as usize, inner_off + len - out.len());
            out.extend_from_slice(&block[start..end]);
        }
        debug_assert_eq!(out.len(), len);
        Ok(out)
    }

    /// Read the authoritative free-blocks counter from the canonical current
    /// superblock buffer, as Linux reads `s_free_blocks_count` from its cached
    /// superblock rather than maintaining a second mutable counter.
    /// # C: O(1) cached metadata read
    pub fn state_free_blocks(&self) -> u64 {
        let bs = u64::from(self.sb.block_size);
        let lba = crate::superblock::SUPERBLOCK_OFFSET / bs;
        let offset = (crate::superblock::SUPERBLOCK_OFFSET % bs) as usize;
        let decode = |bytes: &[u8]| {
            let sb = &bytes[offset..];
            let read = |off: usize| u32::from_le_bytes(sb[off..off+4].try_into().unwrap()) as u64;
            read(crate::superblock::SB_OFF_FREE_BLOCKS_LO) | read(crate::superblock::SB_OFF_FREE_BLOCKS_HI) << 32
        };
        {
            let state = self.state.lock();
            if let Some(block) = state.metadata_image(lba) {
                if block.len() == bs as usize { return decode(&block); }
            }
        }
        self.read_metadata_block_shared(lba).map_or(self.sb.free_blocks_count, |bytes| decode(&bytes))
    }

    /// Read the authoritative free-inodes counter from the superblock buffer.
    /// # C: O(1) cached metadata read
    pub fn state_free_inodes(&self) -> u32 {
        let Ok(sb) = self.read_meta_byte_range(
            crate::superblock::SUPERBLOCK_OFFSET,
            crate::superblock::SUPERBLOCK_LEN) else { return self.sb.free_inodes_count; };
        u32::from_le_bytes(sb[crate::superblock::SB_OFF_FREE_INODES..crate::superblock::SB_OFF_FREE_INODES + 4].try_into().unwrap())
    }
}

#[cfg(test)]
#[path = "transaction/prefetch_tests.rs"]
mod prefetch_tests;
