// JBD2 integration: open the journal inode (sb.journal_inum),
// build an in-memory map from journal-block-index → fs LBA via
// the journal inode's extent tree, run replay against the
// device, then mark the journal clean.
//
// The journal inode is a regular ext4 inode whose data extents
// are the journal device blocks. Its extent mapping uses the same
// validated depth-0/1/2 walker as ordinary regular files.

extern crate alloc;
use alloc::vec::Vec;

mod checkpoint;
mod recovery;
mod log;
mod format;
pub(crate) use format::JournalFormat;
pub use log::JournalLog;
mod fast_commit;
pub(crate) use checkpoint::PendingCheckpoint;

use crate::jbd2::{
    JournalSuperblock,
    JournalSuperblockError,
    JournalLogReader,
    StagedBlock, LogCursor, TransactionError,
};

use crate::mount::{Mount, MountError};

/// Name which of the two space refusals fired and the numbers behind it.
/// Neither is reachable on a journal with room, so each one that appears is a
/// defect with its own arithmetic. # C: O(1)
#[cfg(any(feature = "debug-boot", feature = "debug-eio"))]
fn log_no_space(site: &'static [u8], want: u32, usable: u32, used: u32, pending: bool) {
    klog::write_raw(b"[EXT4-NOSPACE] site=");
    klog::write_raw(site);
    klog::write_raw(b" want=");
    klog::write_dec_u64(want as u64);
    klog::write_raw(b" usable=");
    klog::write_dec_u64(usable as u64);
    klog::write_raw(b" used=");
    klog::write_dec_u64(used as u64);
    klog::write_raw(b" pending=");
    klog::write_raw(if pending { b"y" } else { b"n" });
    klog::write_raw(b"\n");
}

impl Mount {
    const TARGET_WRITE_CLUSTER_BYTES: usize = 128 * 1024;

    /// Commit a transaction: write descriptor + N data blocks +
    /// commit to the journal and make its commit record durable. The staged
    /// target blocks are retained for the checkpoint owner, which later writes
    /// them home and advances the journal SB to clean. Returns the sequence.
    ///
    /// Caller staged the metadata writes by reading-modifying-
    /// writing fs blocks and calling this before any direct
    /// `write_byte_range` to those targets. Failure modes:
    /// - `NoSpace` if the staged set exceeds journal capacity
    /// - `BlockIo` propagated from device errors
    /// # C: O(N staged) journal I/O; checkpoint I/O is owner-dependent
    pub fn commit_metadata(&self, staged: Vec<StagedBlock>) -> Result<u32, MountError> {
        let _owner = self.begin_journal_commit().ok_or(MountError::BadBlock)?;
        let _gate = self.lock_journal_updates();
        self.check_journal_writable()?;
        self.commit_batch_inner()?;
        self.checkpoint_pending()?;
        let credits = crate::JournalCredits::new(staged.len(), 0);
        let scope = self.begin_sealed_journal(credits)?;
        let result = self.publish_prepared_metadata(staged);
        drop(scope);
        result?;
        let mut sequence = 0;
        self.commit_running_with(|mount, blocks| {
            sequence = mount.commit_metadata_deferred(blocks)?;
            Ok(sequence)
        })?;
        self.checkpoint_pending()?;
        Ok(sequence)
    }

    /// Write and durably publish a transaction while retaining its home
    /// blocks for the periodic checkpoint owner. Only the cross-operation
    /// batch commit path uses this entry; public direct commits retain their
    /// historical synchronous checkpoint contract above.
    /// # C: O(N staged) journal I/O; checkpoint I/O is owner-dependent
    pub(crate) fn commit_metadata_deferred(&self, staged: Vec<StagedBlock>) -> Result<u32, MountError> {
        self.check_journal_writable()?;
        if self.state.lock().pending_checkpoints.iter().any(|pending| pending.fast) {
            self.checkpoint_pending()?;
        }
        if let Some(sequence) = self.try_fast_commit(&staged)? { return Ok(sequence); }
        let result = self.publish_metadata(staged, None);
        if let Err(error) = result {
            if error == MountError::BlockIo || crate::mount::errors::is_inconsistency(&error) {
                self.filesystem_error(error, crate::mount::ErrorPhase::Journal, crate::mount::ErrorDisposition::Abort);
            }
        }
        result
    }

    pub(crate) fn check_journal_writable(&self) -> Result<(), MountError> {
        if self.forced_shutdown.load(core::sync::atomic::Ordering::Acquire) {
            return Err(MountError::ForcedShutdown);
        }
        if self.journal_aborted.load(core::sync::atomic::Ordering::Acquire) {
            return Err(MountError::JournalAborted);
        }
        Ok(())
    }

    fn publish_metadata(&self, staged: Vec<StagedBlock>, recovered: Option<(u32, u32)>) -> Result<u32, MountError> {
        let revokes: Vec<u64> = self.state.lock().running_forgets.revokes().copied().collect();
        if staged.is_empty() && revokes.is_empty() { return Ok(0); }
        #[cfg(feature = "debug-fsync-latency")]
        let staged_blocks = staged.len() as u64;
        if !self.has_data_journal() {
            // No journal — fall back to direct writes.
            return self.apply_staged_to_target(&staged).map(|_| 0);
        }
        // A journal advertised by the superblock is a correctness owner, not
        // an optional optimization. Failure to resolve its canonical backing
        // cannot fall through to direct home writes.
        let log = JournalLog::build(self)?;
        let mut sb_bytes = log.read_journal_block(0).map_err(|_| MountError::BlockIo)?;
        let mut jsb = match JournalSuperblock::parse(&sb_bytes) {
            Ok(s) => s,
            Err(e) => return Err(map_journal_superblock_error(e)),
        };
        // Recovery emits in the retained log's format. Ordinary commits use
        // the first-mount negotiated format, never live remount preferences.
        if recovered.is_none() {
            self.journal_format.as_ref().ok_or(MountError::UnsupportedFeature)?.validate(&jsb)?;
        }
        let bs = jsb.block_size as usize;
        let bit64 = jsb.feature_incompat & crate::jbd2::superblock::JBD2_INCOMPAT_64BIT != 0;
        let checksum_mode = jsb.checksum_mode();
        let async_commit = jsb.feature_incompat & crate::jbd2::superblock::JBD2_INCOMPAT_ASYNC_COMMIT != 0;
        let behaviour = self.behaviour();
        if !revokes.is_empty() && jsb.feature_incompat & crate::jbd2::superblock::JBD2_INCOMPAT_REVOKE == 0 {
            if jsb.block_type != 4 { return Err(MountError::UnsupportedFeature); }
            jsb.feature_incompat |= crate::jbd2::superblock::JBD2_INCOMPAT_REVOKE;
            sb_bytes[0x28..0x2c].copy_from_slice(&jsb.feature_incompat.to_be_bytes());
            if !jsb.stamp_checksum(&mut sb_bytes) { return Err(MountError::BadChecksum); }
            if behaviour.barrier { log.write_journal_block_durable(0, &sb_bytes)?; }
            else { log.write_journal_block(0, &sb_bytes)?; }
        }
        // Capability publication above uses the original clean header. Arm
        // the fast tail only in the pending dirty-anchor image below.
        if recovered.is_some() {
            if !jsb.needs_recovery() && self.sb.feature_compat & crate::superblock::COMPAT_FAST_COMMIT != 0 {
                jsb.enable_fast_log(&mut sb_bytes).map_err(map_journal_superblock_error)?;
            }
        } else {
            self.journal_format.as_ref().ok_or(MountError::UnsupportedFeature)?.begin_recording(&mut jsb, &mut sb_bytes)?;
        }
        let transaction_blocks = if recovered.is_some() {
            let blocks = crate::jbd2::emit::transaction_block_count_with_revokes_for(
                staged.len(), revokes.len(), bs, bit64, checksum_mode).map_err(|_| MountError::NoSpace)?;
            u32::try_from(blocks).map_err(|_| MountError::NoSpace)?
        } else {
            self.journal_format.as_ref().ok_or(MountError::UnsupportedFeature)?
                .transaction_blocks(staged.len(), revokes.len())?
        };
        let (mut cursor, first_pending) = {
            let state = self.state.lock();
            (state.journal_cursor.unwrap_or_else(|| LogCursor::new(jsb.start, jsb.first, jsb.full_log_end(), jsb.sequence)),
             state.pending_checkpoints.is_empty())
        };
        if let Some((tid, tail)) = recovered {
            // Leave the old recovery anchor readable through every write of the
            // replacement transaction. Switch to its descriptor only once the
            // complete physical redo is durable.
            if transaction_blocks >= cursor.usable() { return Err(MountError::NoSpace); }
            let mut anchor = sb_bytes.clone();
            anchor[0x18..0x1c].copy_from_slice(&tid.to_be_bytes());
            anchor[0x1c..0x20].copy_from_slice(&tail.to_be_bytes());
            if !jsb.stamp_checksum(&mut anchor) { return Err(MountError::BadChecksum); }
            log.write_journal_block_durable(0, &anchor)?;
            log.write_journal_block_durable(tail, &alloc::vec![0; bs])?;
            cursor = LogCursor::new(tail, jsb.first, jsb.full_log_end(), tid);
            cursor.reserve(1);
        }
        if transaction_blocks > cursor.usable() {
            // A single transaction larger than the journal can never be made
            // to fit. This is the permanent ENOSPC case; checkpointing cannot
            // create log slots inside a transaction that exceeds the log.
            #[cfg(any(feature = "debug-boot", feature = "debug-eio"))]
            log_no_space(b"over-log", transaction_blocks, cursor.usable(), 0, false);
            return Err(MountError::NoSpace);
        }
        // How full the log is and whether anything can be checkpointed out of
        // it are one fact, read once. Sampled apart, a checkpoint that empties
        // the log between them leaves an occupancy from before it and a pending
        // list from after: the transaction is then refused for lack of room in
        // a journal that is entirely free, and the refusal reaches a writing
        // process as an I/O error it cannot retry past.
        // Nothing pending means the log holds nothing that has to be kept: every
        // transaction it recorded has been written home and its tail can be
        // advanced to its head. A non-zero occupancy in that state is stale
        // accounting, not space in use, and believing it refuses transactions a
        // free journal has all the room for. The reference waits for log space
        // and never hands the caller an error; ours reached userspace as EIO.
        let (used, has_pending) = {
            let mut state = self.state.lock();
            if state.pending_checkpoints.is_empty() { state.journal_used = 0; }
            (state.journal_used, !state.pending_checkpoints.is_empty())
        };
        if transaction_blocks > cursor.usable().saturating_sub(used) {
            // JBD2 waits for/checkpoints the oldest committed transactions
            // before rejecting a new transaction for lack of log space. The
            // pending list is the equivalent ownership boundary here: its
            // home blocks are durable journal state and may be checkpointed
            // before this transaction reserves any slots. Re-enter after the
            // checkpoint so the journal superblock and cursor are re-read.
            if has_pending {
                self.checkpoint_pending()?;
                return self.commit_metadata_deferred(staged);
            }
            #[cfg(any(feature = "debug-boot", feature = "debug-eio"))]
            log_no_space(b"occupancy", transaction_blocks, cursor.usable(), used, has_pending);
            return Err(MountError::NoSpace);
        }
        // Completed ordered data is outside redo. Make it stable before any
        // commit record can expose the mapping, including async logs and later
        // transactions retaining an older dirty recovery anchor.
        let data_flush_pending = self.state.lock().data_flush_pending;
        if data_flush_pending && self.behaviour().barrier {
            self.dev.flush().map_err(|_| MountError::BlockIo)?;
        }
        let desc_at = cursor.head;
        let seq = cursor.seq;
        #[cfg(feature = "debug-fsync-latency")]
        let journal_started_ns = crate::fsync_latency::now_ns();
        let mut body = JournalBodyWriter::new(&log, bs, async_commit);
        // Keep the commit record in its own device write. Linux's JBD2
        // commit phase is distinct from the descriptor/data body even when
        // the body itself was coalesced into a large BIO. Async commit still
        // posts this record before waiting for the body; synchronous commit
        // waits for the body first via JournalBodyWriter::flush.
        let emit_result = crate::jbd2::emit::emit_transaction_with_revokes_split(
            seq, &staged, &revokes, bs, bit64, &jsb.uuid, checksum_mode,
            |is_commit, block| {
                let at = cursor.reserve(1);
                if is_commit {
                    // All body runs have been posted before the commit
                    // record is posted, but neither side is waited yet.
                    body.flush()?;
                    if async_commit { body.submit(at, block) }
                    else { body.push(at, block) }
                } else {
                    body.push(at, block)
                }
            },
        );
        emit_result
        .map_err(|e| match e {
            TransactionError::Emit(crate::jbd2::EmitError::BlockNumber) => MountError::BadBlock,
            TransactionError::Emit(_) => MountError::NoSpace,
            TransactionError::Write(e) => e,
        })?;
        // The transaction just emitted used `seq`; the next retained
        // transaction must carry the next JBD2 sequence number. Leaving the
        // cursor unchanged makes multiple pending transactions
        // indistinguishable during recovery and breaks checkpoint ordering.
        cursor.bump_seq();
        // The whole body reaches the device before the barrier below, exactly
        // as it did when each block was its own request.
        body.flush()?;
        body.wait()?;
        #[cfg(feature = "debug-fsync-latency")]
        crate::fsync_latency::report(b"journal-body", journal_started_ns, staged_blocks);
        // WAL barrier (jbd2 write-ahead, ext4fix §6.1): make the journal body
        // durable, THEN durably record s_start=desc_at + s_sequence=seq in the
        // journal SB, THEN (and only then) write the targets. Previously s_start
        // stayed 0 ("nothing to recover") for the whole window, so a crash after
        // the commit block but before the target writes finished lost the txn and
        // left the fs half-updated. Now such a crash replays [desc_at..commit].
        let mut sb_bytes = sb_bytes;
        sb_bytes[0x18..0x1C].copy_from_slice(&seq.to_be_bytes());      // s_sequence = seq
        sb_bytes[0x1C..0x20].copy_from_slice(&desc_at.to_be_bytes());  // s_start = desc_at
        if !jsb.stamp_checksum(&mut sb_bytes) { return Err(MountError::BadChecksum); }
        #[cfg(feature = "debug-fsync-latency")]
        let publish_started_ns = crate::fsync_latency::now_ns();
        // The first transaction's journal superblock publication is the
        // durability point when barriers are enabled. Its preflush makes the
        // already-submitted body durable first; FUA (or the block layer's
        // postflush fallback) makes this publication durable before any
        // checkpoint target write. `nobarrier` is Linux's explicit opt-out
        // from those device-cache promises, so preserve ordering but do not
        // manufacture flushes the mount asked us not to issue.
        if first_pending {
            if self.behaviour().barrier {
                log.write_journal_block_durable(0, &sb_bytes)?;
            } else {
                log.write_journal_block(0, &sb_bytes)?;
            }
        } else {
            // The oldest pending transaction remains the recovery anchor. The
            // later commit record is made durable without moving that anchor.
            if self.behaviour().barrier { log.device().flush().map_err(|_| MountError::BlockIo)?; }
        }
        #[cfg(feature = "debug-fsync-latency")]
        crate::fsync_latency::report(b"journal-publish", publish_started_ns, staged_blocks);
        // The commit record is durable and the transaction is now owned by
        // the checkpoint pass. Keeping s_start non-zero is intentional: if a
        // crash happens before home writeback, recovery replays this record.
        // The clean-superblock write is made only after the target flush.
        let mut state = self.state.lock();
        state.commit_metadata_forgets();
        state.pin_checkpoint_metadata(&staged);
        state.pending_checkpoints.push(PendingCheckpoint {
            staged: staged.into_iter().map(|block| (block.target_lba, block)).collect(), seq, fast: false });
        state.journal_cursor = Some(cursor);
        state.journal_used = state.journal_used.saturating_add(transaction_blocks as u32);
        Ok(seq)
    }

    /// Write each staged block to its target LBA verbatim.
    fn apply_staged_to_target<'a>(&self, staged: impl IntoIterator<Item = &'a StagedBlock>) -> Result<(), MountError> {
        #[cfg(feature = "debug-faultcost")]
        let _src = crate::WriteSource::checkpoint();
        let bs = self.sb.block_size as u64;
        let block_bytes = bs as usize;
        for (start_lba, run) in coalesce_target_writes(
            staged, block_bytes, Self::TARGET_WRITE_CLUSTER_BYTES)?
        {
            // Checkpoint writes belong to the journal, not to whoever
            // happened to dirty the block, so they carry the journal's
            // priority too. Coalesce adjacent targets into one BIO-sized
            // request, as Linux writeback does.
            self.write_prioritized_owned(&*self.dev, start_lba * bs, run)?;
        }
        Ok(())
    }
}

fn coalesce_target_writes<'a>(
    staged: impl IntoIterator<Item = &'a StagedBlock>, block_bytes: usize, max_bytes: usize,
) -> Result<Vec<(u64, Vec<u8>)>, MountError> {
    if block_bytes == 0 || max_bytes < block_bytes { return Err(MountError::BlockIo); }
    let mut runs = Vec::new();
    let mut run_start = None;
    let mut next_lba = 0u64;
    let mut run = Vec::new();
    for s in staged {
        if s.data.len() != block_bytes { return Err(MountError::BlockIo); }
        let contiguous = run_start.is_some()
            && s.target_lba == next_lba
            && run.len().saturating_add(block_bytes) <= max_bytes;
        if !contiguous && !run.is_empty() {
            runs.push((run_start.unwrap(), core::mem::take(&mut run)));
        }
        if run_start.is_none() || !contiguous { run_start = Some(s.target_lba); }
        run.extend_from_slice(&s.data);
        next_lba = s.target_lba + 1;
    }
    if !run.is_empty() { runs.push((run_start.unwrap(), run)); }
    Ok(runs)
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::coalesce_target_writes;
    use crate::jbd2::StagedBlock;

    fn block(lba: u64, value: u8) -> StagedBlock {
        StagedBlock { target_lba: lba, data: vec![value; 4] }
    }

    #[test]
    fn coalesces_adjacent_blocks_and_splits_gaps() {
        let staged = [block(10, 1), block(11, 2), block(13, 3)];
        let runs = coalesce_target_writes(&staged, 4, 8).unwrap();
        assert_eq!(runs, vec![(10, vec![1, 1, 1, 1, 2, 2, 2, 2]), (13, vec![3; 4])]);
    }

    #[test]
    fn splits_a_contiguous_run_at_the_bio_bound() {
        let staged = [block(20, 1), block(21, 2), block(22, 3)];
        let runs = coalesce_target_writes(&staged, 4, 8).unwrap();
        assert_eq!(runs.len(), 2);
        assert_eq!(runs[0].0, 20);
        assert_eq!(runs[1].0, 22);
    }

    #[test]
    fn rejects_a_partial_staged_block() {
        let staged = [StagedBlock { target_lba: 1, data: vec![0; 3] }];
        assert_eq!(coalesce_target_writes(&staged, 4, 8), Err(crate::MountError::BlockIo));
    }
}

/// Accumulate journal-body blocks into contiguous device runs.
///
/// Every block of a transaction used to be its own `submit_sync`: a 512-block
/// transaction meant 512 serialised round-trips through the queue before the
/// commit barrier could even start. The reference submits the log as bios that
/// span many blocks, and a transaction's blocks are laid out sequentially in
/// the log, so they coalesce almost perfectly. The bytes, their order and the
/// barrier that follows them are unchanged; only the number of requests drops.
struct JournalBodyWriter<'a, 'm> {
    log:       &'a JournalLog<'m>,
    block_len: usize,
    /// Device byte offset the buffered run starts at.
    run_at:    Option<u64>,
    /// Device byte offset the next block must land at to extend the run.
    next_at:   u64,
    run:       Vec<u8>,
    async_io:  bool,
    pending:   Vec<block::submit_wait::SubmittedIo>,
}

impl<'a, 'm> JournalBodyWriter<'a, 'm> {
    fn new(log: &'a JournalLog<'m>, block_len: usize, async_io: bool) -> Self {
        Self { log, block_len, run_at: None, next_at: 0, run: Vec::new(),
               async_io, pending: Vec::new() }
    }

    /// Buffer one journal block, flushing first when it does not extend the
    /// current run or the run has reached the request cluster.
    /// # C: O(block) amortised, one device write per run
    fn push(&mut self, jblk: u32, data: &[u8]) -> Result<(), MountError> {
        if data.len() != self.block_len { return Err(MountError::BlockIo); }
        let bs = self.log.mount.sb.block_size as u64;
        let at = self.log.map(jblk).ok_or(MountError::NotFound)? * bs;
        let extends = self.run_at.is_some()
            && at == self.next_at
            && self.run.len().saturating_add(self.block_len) <= Mount::TARGET_WRITE_CLUSTER_BYTES;
        if !extends { self.flush()?; self.run_at = Some(at); }
        self.run.extend_from_slice(data);
        self.next_at = at + self.block_len as u64;
        Ok(())
    }

    /// Issue the buffered run, if any. # C: one device write
    fn flush(&mut self) -> Result<(), MountError> {
        let Some(at) = self.run_at.take() else { self.run.clear(); return Ok(()); };
        if self.run.is_empty() { return Ok(()); }
        #[cfg(feature = "debug-faultcost")]
        let _src = crate::WriteSource::journal();
        let mut req = self.log.mount.journal_write_request(self.log.device(), at, core::mem::take(&mut self.run))?;
        if self.async_io {
            self.pending.push(block::submit_wait::submit_async(self.log.device(), req));
        } else {
            let result = self.log.device().submit_sync(&mut req).map_err(|_| MountError::BlockIo);
            self.run = req.buffer;
            self.run.clear();
            result?;
        }
        Ok(())
    }

    /// Post a commit record after the body runs have been posted.
    fn submit(&mut self, jblk: u32, data: &[u8]) -> Result<(), MountError> {
        if !self.async_io { return Err(MountError::UnsupportedFeature); }
        if data.len() != self.block_len { return Err(MountError::BlockIo); }
        self.flush()?;
        let bs = self.log.mount.sb.block_size as u64;
        let at = self.log.map(jblk).ok_or(MountError::NotFound)? * bs;
        let req = self.log.mount.journal_write_request(self.log.device(), at, data.to_vec())?;
        self.pending.push(block::submit_wait::submit_async(self.log.device(), req));
        Ok(())
    }

    fn wait(&mut self) -> Result<(), MountError> {
        for io in self.pending.drain(..) {
            let (_, result) = io.wait();
            result.map_err(|_| MountError::BlockIo)?;
        }
        Ok(())
    }
}

pub(crate) fn map_journal_superblock_error(error: JournalSuperblockError) -> MountError {
    match error {
        JournalSuperblockError::BadChecksum => MountError::BadChecksum,
        JournalSuperblockError::BadFeatures | JournalSuperblockError::BadChecksumType => {
            MountError::UnsupportedFeature
        }
        JournalSuperblockError::Short
        | JournalSuperblockError::BadMagic
        | JournalSuperblockError::BadGeometry
        | JournalSuperblockError::BadType => MountError::BlockIo,
    }
}
