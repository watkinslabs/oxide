

use super::{Mount, MountError};

impl Mount {
    /// Enable cross-operation batching. Idempotent. # C: O(1)
    pub fn begin_batch(&self) {
        self.txn_acquire();
        {
            let mut s = self.state.lock();
            s.batch = true;
            if s.running_buffers.is_none() { s.running_buffers = Some(alloc::collections::BTreeSet::new()); }
        }
        self.txn_release();
    }

    /// Commit the running transaction while excluding metadata readers and
    /// mutators from the running_buffers-drain through the final target-device write.
    /// # C: O(N running_buffers blocks) + one journal commit
    pub fn commit_batch(&self) -> Result<(), MountError> {
        self.commit_batch_for(None, true).map(|_| ())
    }

    /// Commit the running transaction from the periodic journal owner. The
    /// commit record is made durable, but its home blocks remain for the
    /// checkpoint pass instead of extending this timer's critical section.
    /// # C: O(N running_buffers blocks) journal I/O; home writeback is asynchronous
    pub(crate) fn commit_batch_background(&self) -> Result<(), MountError> {
        self.commit_batch_for(None, false).map(|_| ())
    }

    /// Wait for the relevant journal commit; checkpoint only for whole-fs sync.
    /// Return whether commit, checkpoint or fallback completed a device fence.
    /// # C: O(transaction I/O)
    pub(crate) fn commit_batch_for(&self, inode: Option<(u32, bool)>, wait_checkpoint: bool) -> Result<bool, MountError> {
        #[cfg(feature = "debug-fsync-latency")]
        let gate_ns = crate::fsync_latency::now_ns();
        let Some(_owner) = self.begin_journal_commit() else { return Ok(false); };
        let gate = self.lock_journal_updates();
        let needed = inode.map_or(true, |(ino, datasync)| self.inode_sync_needed(ino, datasync));
        #[cfg(feature = "debug-fsync-latency")]
        crate::fsync_latency::report(b"batch-gate", gate_ns, 0);
        #[cfg(feature = "debug-fsync-latency")]
        let staged_blocks = self.state.lock().running_buffers.as_ref().map_or(0, |s| s.len() as u64);
        #[cfg(feature = "debug-fsync-latency")]
        let commit_ns = crate::fsync_latency::now_ns();
        let _gate = gate;
        let result = if needed { self.commit_batch_inner() } else { Ok(false) };
        #[cfg(feature = "debug-fsync-latency")]
        crate::fsync_latency::report(b"batch-commit", commit_ns, staged_blocks);
        let mut barriered = result?;
        if wait_checkpoint {
            let pending = !self.state.lock().pending_checkpoints.is_empty();
            self.checkpoint_pending()?;
            barriered |= pending && self.behaviour().barrier;
        }
        // With no new transaction barrier, regular-file fsync must fence
        // completed data even on a journalled mount. Metadata-free overwrites
        // do not manufacture a new journal transaction solely for this flush.
        // Background writeback leaves the barrier generation untouched.
        if !barriered && self.behaviour().barrier
            && (wait_checkpoint || inode.is_some())
        {
            self.dev.flush().map_err(|_| MountError::BlockIo)?;
            let generation = self.state.lock().committed_generation;
            self.mark_generation_barriered(generation);
            return Ok(true);
        }
        Ok(barriered)
    }

    /// Exclude other transaction handles until the returned guard is released.
    pub(super) fn lock_journal_updates(&self) -> BatchCommitGuard<'_> {
        loop {
            self.txn_acquire();
            {
                let mut state = self.state.lock();
                state.sealing_handles = true;
                if state.handles.is_empty() { break; }
            }
            self.txn_release();
            // SAFETY: commit admission holds no lock while active metadata
            // handles finish and notify the mount's batch waiters.
            let _ = unsafe {
                sched::live::wait_event_uninterruptible(&self.batch_wait,
                    || self.state.lock().handles.is_empty())
            };
        }
        BatchCommitGuard(self)
    }

    /// Drain and checkpoint the old data mode, then commit the inode's new mode
    /// as a separate synchronous transaction. No inode writer may join the
    /// transition between the checkpoint and flag publication. # C: O(staged blocks)
    pub(crate) fn persist_journal_mode(&self, _owner: &super::JournalCommit, ino: u32, flags: u32, ctime: vfs::Timespec64)
        -> Result<(), MountError>
    {
        let _gate = self.lock_journal_updates();
        self.check_journal_writable()?;
        self.commit_batch_inner()?;
        self.checkpoint_pending()?;

        // Small hosted/standalone mounts run one transaction per operation.
        // Use the same handle admission and publication contract as a mounted batch,
        // then restore the mount's original batching policy.
        let batched = {
            let mut state = self.state.lock();
            let batched = state.batch;
            if !batched {
                debug_assert!(state.running_buffers.is_none());
                state.batch = true;
                state.finish_running_metadata(true);
            }
            batched
        };
        let handle = self.journal_handle_start();
        let result = self.stage_inode_flags(ino, flags, ctime).and_then(|()| self.commit_batch_inner());
        drop(handle);
        if !batched {
            let mut state = self.state.lock();
            state.batch = false;
            state.running_buffers = None;
        }
        result.map(|_| ())
    }

    pub(super) fn commit_batch_inner(&self) -> Result<bool, MountError> {
        if !self.state.lock().batch { return Ok(false); }
        let staged = self.snapshot_running_metadata()?;
        if !staged.is_empty() || !self.state.lock().running_forgets.is_empty() {
            self.commit_metadata_deferred(staged.clone())?;
            let mut s = self.state.lock();
            // Checkpoint membership already pins canonical current images.
            // Retire only running membership under sealed update admission.
            s.finish_running_metadata(true);
            s.committed_generation = s.running_generation;
            s.running_generation = 0;
            drop(s);
            let reclaimed_barrier = self.retire_committed_frees()?;
            return Ok(reclaimed_barrier || (self.has_data_journal() && self.behaviour().barrier));
        }
        // Current metadata remains transaction-pinned until every journal/home write
        // succeeds. Readers therefore see one coherent version throughout
        // writeback; the transaction gate excludes mutators from adding a newer
        // version before this committed generation is retired.
        let mut state = self.state.lock();
        state.finish_running_metadata(true);
        state.committed_generation = state.committed_generation.max(state.running_generation);
        state.running_generation = 0;
        drop(state);
        self.retire_committed_frees()
    }

    /// Keep the running transaction bounded at top-level operation boundaries.
    /// # C: amortized O(1); O(N) on the commit tick
    /// The running batch has filled: ask for a commit, do not perform one.
    ///
    /// The reference wakes its journal thread here. An operation that tips the
    /// batch over is simply the one that happened to be running; making it also
    /// write the journal, flush the ordered data and drive the block layer puts
    /// all of that under whatever it was doing, which is why a `rename` was the
    /// kernel's deepest call path. Flagging and waking hands the work to the
    /// periodic committer, which runs it on its own stack.
    ///
    /// The hard ceiling is the backpressure the reference gets from a full
    /// journal: a batch that keeps growing while the committer has not yet run
    /// must not grow without bound, so a normal caller waits for the periodic
    /// committer. The flusher callback cannot wait on itself and hands control
    /// back to the enclosing pass instead.
    /// # C: O(1), or waits at the ceiling
    pub(crate) fn maybe_commit_batch(&self) -> Result<(), MountError> {
        const BATCH_MAX_BLOCKS: usize = 512;
        /// Growth tolerated between the flag and the committer's next visit.
        const BATCH_CEILING_BLOCKS: usize = BATCH_MAX_BLOCKS * 4;
        if self.creating.load(::core::sync::atomic::Ordering::Acquire)
            || self.commit_owner.load(::core::sync::atomic::Ordering::Acquire) != 0
        { return Ok(()); }
        let blocks = {
            let s = self.state.lock();
            if !s.handles.is_empty() { 0 } else { s.running_buffers.as_ref().map_or(0, |m| m.len()) }
        };
        if blocks >= BATCH_CEILING_BLOCKS {
            self.batch_full.store(true, ::core::sync::atomic::Ordering::Release);
            block::pagecache::wake_flusher();
            // The flusher owns the callback stack and its later commit pass.
            // Waiting here would wait for this same thread to return, so the
            // callback must hand the commit back to its caller.
            if !block::pagecache::in_flusher_context() {
                // SAFETY: this process-context waiter owns no transaction or
                // mount-state lock; the flusher wakes it after the commit.
                let _ = unsafe { sched::live::wait_event_uninterruptible(&self.batch_wait, || {
                    let s = self.state.lock();
                    s.running_buffers.as_ref().map_or(true, |running_buffers| running_buffers.len() < BATCH_CEILING_BLOCKS)
                }) };
            }
        }
        if blocks >= BATCH_MAX_BLOCKS {
            self.batch_full.store(true, ::core::sync::atomic::Ordering::Release);
            block::pagecache::wake_flusher();
        }
        Ok(())
    }

}

pub(super) struct BatchCommitGuard<'a>(&'a Mount);

impl Drop for BatchCommitGuard<'_> {
    fn drop(&mut self) {
        self.0.state.lock().sealing_handles = false;
        self.0.txn_release();
        self.0.batch_wait.wake_all();
    }
}
