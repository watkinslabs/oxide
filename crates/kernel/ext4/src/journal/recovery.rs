//! Mount-time journal configuration, replay and durable tail retirement.

use super::{JournalLog, map_journal_superblock_error};
use crate::jbd2::{JournalSuperblock, JournalLogReader, ReplayError, ReplayStats};
use crate::mount::{Mount, MountError};
use crate::superblock::INCOMPAT_RECOVER;

impl Mount {
    /// Persist the mounted journal format after recovery or writable admission.
    /// Replay is intentionally performed before this operation:
    /// the existing feature words are the authority for reading an old log.
    /// # C: O(1) journal-superblock I/O
    pub fn configure_journal_format(&self) -> Result<(), MountError> {
        let Some(format) = &self.journal_format else { return Ok(()); };
        let log = JournalLog::build(self)?;
        let old = log.read_journal_block(0).map_err(|_| MountError::BlockIo)?;
        let mut jsb = JournalSuperblock::parse(&old).map_err(map_journal_superblock_error)?;
        let mut bytes = old;
        if format.configure(&mut jsb, &mut bytes)? { log.write_journal_block(0, &bytes)?; }
        // A previous failed flush can leave matching volatile bytes. Writable
        // admission must establish durability even when no rewrite is needed.
        log.device().flush().map_err(|_| MountError::BlockIo)
    }

    /// Replay the on-disk journal if `INCOMPAT_RECOVER` is set
    /// plus a resolved internal or external backing. After replay, marks the
    /// journal clean (sets `s_start = 0` in the journal SB on
    /// disk). No-op for filesystems with no journal or a clean
    /// log. Returns replay stats.
    /// # C: O(journal_size / fs_block) I/O
    pub fn recover_journal(&self) -> Result<Option<ReplayStats>, MountError> {
        self.check_journal_writable()?;
        if (self.sb.feature_incompat & INCOMPAT_RECOVER) == 0 { return Ok(None); }
        if matches!(self.journal_backing, crate::mount::JournalBacking::None) { return Ok(None); }
        let log = JournalLog::build(self)?;
        let sb_bytes = log.read_journal_block(0).map_err(|_| MountError::BlockIo)?;
        let jsb = match JournalSuperblock::parse(&sb_bytes) {
            Ok(s) => s,
            Err(e) => return Err(map_journal_superblock_error(e)),
        };
        let err = |error| match error {
            ReplayError::BadChecksum => MountError::BadChecksum,
            ReplayError::BlockIo | ReplayError::Corrupt => MountError::BlockIo,
        };
        let end = crate::jbd2::replay::scan(&log, &jsb).map_err(err)?;
        let fast = if jsb.needs_recovery() {
            super::fast_commit::scan(&log, &jsb, end.0, self.sb.inode_size)?
        } else { Default::default() };
        self.check_journal_writable()?;
        let stats = crate::jbd2::replay::replay_scanned(&log, &*self.dev, &jsb, end).map_err(err)?;
        self.check_journal_writable()?;
        if stats.txns_replayed > 0 {
            self.restore_error_history_after_replay()?;
            // Replay bypasses Mount's normal metadata publication path. Drop
            // buffered metadata and allocator summaries before subsequent lookups.
            self.invalidate_all_metadata_cache();
            self.invalidate_allocator_summaries();
        }
        if fast.present() {
            self.check_journal_writable()?;
            let mut checkpointed = false;
            // Mount is private throughout replay. An incomplete application
            // must leave the existing recovery anchor for the next mount.
            let handle = self.begin_recovery_journal(&jsb)?;
            fast.apply(self, &log, &jsb)?;
            drop(handle);
            self.commit_running_with(|m, blocks| {
                let seq = m.publish_metadata(blocks, Some(end))?;
                m.checkpoint_pending()?;
                checkpointed = true;
                Ok(seq)
            })?;
            if checkpointed { return Ok(Some(stats)); }
        }
        if jsb.needs_recovery() {
            self.check_journal_writable()?;
            // Skip the first uncommitted sequence when restarting this log.
            let end = jsb.sequence.wrapping_add(stats.txns_replayed);
            self.mark_journal_clean_seq(&log, &jsb, end.wrapping_add(1), || u64::from(stats.blocks_applied))?;
        }
        Ok(Some(stats))
    }

    /// Order all home writes before retirement and set the next log sequence.
    /// # C: O(1) device barrier and journal-superblock I/O
    pub(crate) fn mark_journal_clean_seq(&self, log: &JournalLog, jsb: &JournalSuperblock,
                                         next_seq: u32, blocks: impl FnOnce() -> u64) -> Result<(), MountError>
    {
        let mut sb_bytes = log.read_journal_block(0).map_err(|_| MountError::BlockIo)?;
        if sb_bytes.len() < 0x20 { return Err(MountError::BlockIo); }
        sb_bytes[0x18..0x1C].copy_from_slice(&next_seq.to_be_bytes());
        sb_bytes[0x1C..0x20].copy_from_slice(&0u32.to_be_bytes());
        if jsb.block_type == 4 {
            let incompat = jsb.feature_incompat & !crate::jbd2::superblock::JBD2_INCOMPAT_FAST_COMMIT;
            sb_bytes[0x28..0x2c].copy_from_slice(&incompat.to_be_bytes());
        }
        if !jsb.stamp_checksum(&mut sb_bytes) { return Err(MountError::BadChecksum); }
        #[cfg(not(feature = "debug-fsync-latency"))]
        let _ = blocks;
        // If the clean marker persists across a power loss, every replayed or
        // checkpointed home block must already be on stable storage.
        #[cfg(feature = "debug-fsync-latency")]
        let started = crate::fsync_latency::now_ns();
        if self.behaviour().barrier { self.dev.flush().map_err(|_| MountError::BlockIo)?; }
        #[cfg(feature = "debug-fsync-latency")]
        crate::fsync_latency::report(b"target-flush", started, blocks());
        log.write_journal_block(0, &sb_bytes)
    }
}
