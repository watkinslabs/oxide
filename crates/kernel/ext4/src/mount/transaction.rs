use alloc::vec::Vec;
#[cfg(test)]
use crate::jbd2::StagedBlock;
use super::super::{Mount, MountError};

#[path = "transaction/handle.rs"]
mod handle;
pub(crate) use handle::{JournalScope, JournalReservation};
#[path = "transaction/admission.rs"]
mod admission;
#[path = "transaction/credits.rs"]
mod credits;
pub use credits::JournalCredits;
#[path = "transaction/pool.rs"]
mod pool;
pub(crate) use pool::JournalHandles;
#[path = "transaction/budgets.rs"]
pub(crate) mod budgets;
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

impl crate::mount::MountState {
    /// Allocate the running metadata transaction number. # C: O(1)
    pub(super) fn ensure_running_generation(&mut self) -> u64 {
        if self.running_generation == 0 {
            self.next_generation = self.next_generation.wrapping_add(1).max(1);
            self.running_generation = self.next_generation;
        }
        self.running_generation
    }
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

    /// Reserve this operation's metadata homes and revokes before entering its body.
    /// Nested operations share the outer grant. # C: admission + F + journal I/O
    #[track_caller]
    pub fn run_journaled<R>(&self, credits: JournalCredits,
        f: impl FnOnce(&Self) -> Result<R, MountError>) -> Result<R, MountError>
    {
        let scope = self.begin_journal(credits)?;
        scope.finish(f(self))
    }

    /// Commit immediate operations while leaving home writeback to checkpoint.
    /// # C: admission + F + journal I/O
    #[track_caller]
    pub(crate) fn run_journaled_deferred<R>(&self, credits: JournalCredits,
        f: impl FnOnce(&Self) -> Result<R, MountError>) -> Result<R, MountError>
    {
        let scope = self.begin_journal(credits)?;
        scope.finish_deferred(f(self))
    }

    pub(crate) fn current_handle(&self) -> bool {
        let id = ctx_id();
        let state = self.state.lock();
        state.handles.contains_key(&id)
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
    #[track_caller]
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

    /// Inject a publisher fault into an isolated immediate-mode fixture.
    #[cfg(test)]
    pub(crate) fn run_journaled_inner<R>(&self, credits: JournalCredits,
        f: impl FnOnce(&Self) -> Result<R, MountError>,
        publish: impl FnOnce(&Self, Vec<StagedBlock>) -> Result<u32, MountError>) -> Result<R, MountError>
    {
        let scope = self.begin_journal(credits)?;
        let operation = f(self);
        drop(scope);
        self.commit_running_with(publish)?;
        operation
    }

    /// Retain the caller's existing grant. # C: O(log active) + F
    pub(crate) fn run_journaled_joined<R>(&self,
        f: impl FnOnce(&Self) -> Result<R, MountError>) -> Result<R, MountError>
    {
        pmm::kassert!(self.current_handle(), "joined metadata requires an active journal handle");
        let scope = self.begin_journal(JournalCredits::ZERO)?;
        scope.finish(f(self))
    }

    /// Pin quota activation while determining and spending the creation grant.
    /// # C: operation planning + F + journal I/O
    pub(crate) fn create_op<R>(&self, plan: impl FnOnce(&Self) -> Result<JournalCredits, MountError>,
        f: impl FnOnce(&Self) -> Result<R, MountError>) -> Result<R, MountError>
    {
        // SAFETY: activation ownership precedes journal admission and inode allocation.
        let _activation = unsafe { self.quota_activation.read() };
        let scope = self.begin_journal(self.planned_credits(plan)?)?;
        let result = f(self);
        if matches!(result, Err(MountError::BlockIo))
            && !self.journal_aborted.load(core::sync::atomic::Ordering::Acquire) {
            self.filesystem_error(MountError::BlockIo, crate::mount::ErrorPhase::Metadata,
                crate::mount::ErrorDisposition::Policy);
        }
        scope.finish_deferred(result)
    }

    /// Replay bypasses live allocation publication; retire derived indexes
    /// before normal allocation resumes. # C: O(indexed groups)
    pub(crate) fn invalidate_allocator_summaries(&self) {
        let mut s = self.state.lock();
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
        let superblock_offset = self.superblock_offset();
        let lba = superblock_offset / bs;
        let offset = (superblock_offset % bs) as usize;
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
            self.superblock_offset(),
            crate::superblock::SUPERBLOCK_LEN) else { return self.sb.free_inodes_count; };
        u32::from_le_bytes(sb[crate::superblock::SB_OFF_FREE_INODES..crate::superblock::SB_OFF_FREE_INODES + 4].try_into().unwrap())
    }
}

#[cfg(test)]
#[path = "transaction/prefetch_tests.rs"]
mod prefetch_tests;

#[cfg(test)]
#[path = "transaction/handle_tests.rs"]
mod handle_tests;
