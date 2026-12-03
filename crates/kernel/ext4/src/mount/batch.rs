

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
        self.publish_and_checkpoint(inode, wait_checkpoint, true)
    }

    pub(in crate::mount) fn publish_and_checkpoint(&self, inode: Option<(u32, bool)>,
        wait_checkpoint: bool, sync_request: bool) -> Result<bool, MountError>
    {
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
        if sync_request && !barriered && self.behaviour().barrier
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
    /// # C: O(active handle drain)
    pub(crate) fn lock_journal_updates(&self) -> BatchCommitGuard<'_> {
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

        // Already sealed by the mode-change publisher. Waiting on ordinary
        // admission here would wait for this very publisher to unseal updates.
        let scope = self.begin_sealed_journal(crate::JournalCredits::new(1, 0))?;
        let result = self.stage_inode_flags(ino, flags, ctime);
        drop(scope);
        self.commit_batch_inner()?;
        result
    }

    /// # C: O(running metadata + journal I/O)
    pub(crate) fn commit_batch_inner(&self) -> Result<bool, MountError> {
        self.commit_running_with(|mount, staged| mount.commit_metadata_deferred(staged))
    }

    /// Seal current images once. Recovery supplies its own on-disk anchor.
    /// # C: O(running metadata + journal I/O)
    pub(crate) fn commit_running_with(&self, publish: impl FnOnce(&Self,
        alloc::vec::Vec<crate::jbd2::StagedBlock>) -> Result<u32, MountError>) -> Result<bool, MountError>
    {
        if self.state.lock().running_buffers.is_none() { return Ok(false); }
        self.check_journal_writable()?;
        let staged = self.snapshot_running_metadata()?;
        let changed = !staged.is_empty() || !self.state.lock().running_forgets.is_empty();
        if changed {
            if let Err(error) = publish(self, staged) {
                if !self.journal_aborted.load(core::sync::atomic::Ordering::Acquire) {
                    self.filesystem_error(error, crate::mount::ErrorPhase::Journal, crate::mount::ErrorDisposition::Abort);
                }
                return Err(error);
            }
        }
        let mut state = self.state.lock();
        let batch = state.batch;
        state.finish_running_metadata(batch);
        state.committed_generation = state.committed_generation.max(state.running_generation);
        state.running_generation = 0;
        drop(state);
        let reclaimed = self.retire_committed_frees()?;
        if changed { self.maybe_queue_superblock_update(); }
        Ok(reclaimed || (changed && self.has_data_journal() && self.behaviour().barrier))
    }

}

pub(crate) struct BatchCommitGuard<'a>(&'a Mount);

impl Drop for BatchCommitGuard<'_> {
    fn drop(&mut self) {
        self.0.state.lock().sealing_handles = false;
        self.0.txn_release();
        self.0.batch_wait.wake_all();
    }
}
