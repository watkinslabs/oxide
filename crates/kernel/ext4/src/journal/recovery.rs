//! Mount-time journal configuration, replay and durable tail retirement.

use super::{ExtentLogReader, map_journal_superblock_error};
use crate::jbd2::{JournalSuperblock, JournalLogReader, ReplayError, ReplayStats};
use crate::jbd2::checksum::ChecksumMode;
use crate::mount::{Mount, MountError};
use crate::superblock::INCOMPAT_RECOVER;

impl Mount {
    /// Apply an explicit ext4 journal checksum mount option to the clean JBD2
    /// superblock. Replay is intentionally performed before this operation:
    /// the existing feature words are the authority for reading an old log.
    /// # C: O(1) journal-superblock I/O
    pub fn configure_journal_checksum(&self) -> Result<(), MountError> {
        let behaviour = self.opts().behaviour;
        let enabled = behaviour.journal_checksum.unwrap_or(false) || behaviour.journal_async_commit;
        if behaviour.journal_checksum.is_none() && !behaviour.journal_async_commit { return Ok(()); }
        if self.sb.journal_inum == 0 { return Ok(()); }
        let jinode = self.read_inode(self.sb.journal_inum)?;
        let log = ExtentLogReader::build(self, &jinode)?;
        let old = log.read_journal_block(0).map_err(|_| MountError::BlockIo)?;
        let mut jsb = JournalSuperblock::parse(&old).map_err(map_journal_superblock_error)?;
        if jsb.needs_recovery() { return Err(MountError::UnsupportedFeature); }
        let desired = if enabled {
            if self.sb.has_metadata_csum() { ChecksumMode::V3 } else { ChecksumMode::V1 }
        } else { ChecksumMode::None };
        let async_bit = crate::jbd2::superblock::JBD2_INCOMPAT_ASYNC_COMMIT;
        if jsb.checksum_mode() == desired
            && (jsb.feature_incompat & async_bit != 0) == behaviour.journal_async_commit {
            return Ok(());
        }
        // JBD2's v1 superblock has no feature words. Linux only changes the
        // checksum feature set on the v2 superblock format; refusing here is
        // safer than writing bytes that replay will never read.
        if jsb.block_type != 4 { return Err(MountError::UnsupportedFeature); }
        jsb.set_checksum_mode(desired);
        if behaviour.journal_async_commit { jsb.feature_incompat |= async_bit; }
        else { jsb.feature_incompat &= !async_bit; }
        let mut bytes = old;
        bytes[0x24..0x28].copy_from_slice(&jsb.feature_compat.to_be_bytes());
        bytes[0x28..0x2C].copy_from_slice(&jsb.feature_incompat.to_be_bytes());
        bytes[0x50] = jsb.checksum_type;
        if !jsb.stamp_checksum(&mut bytes) { return Err(MountError::BadChecksum); }
        log.write_journal_block(0, &bytes)?;
        self.dev.flush().map_err(|_| MountError::BlockIo)
    }

    /// Replay the on-disk journal if `INCOMPAT_RECOVER` is set
    /// + `sb.s_journal_inum != 0`. After replay, marks the
    /// journal clean (sets `s_start = 0` in the journal SB on
    /// disk). No-op for filesystems with no journal or a clean
    /// log. Returns replay stats.
    /// # C: O(journal_size / fs_block) I/O
    pub fn recover_journal(&self) -> Result<Option<ReplayStats>, MountError> {
        if (self.sb.feature_incompat & INCOMPAT_RECOVER) == 0 { return Ok(None); }
        if self.sb.journal_inum == 0 { return Ok(None); }
        let jinode = self.read_inode(self.sb.journal_inum)?;
        let log = ExtentLogReader::build(self, &jinode)?;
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
        let stats = crate::jbd2::replay::replay_scanned(&log, &*self.dev, &jsb, end).map_err(err)?;
        if stats.txns_replayed > 0 {
            self.restore_error_history_after_replay()?;
            // Replay bypasses Mount's normal metadata publication path. Drop
            // buffered metadata and allocator summaries before subsequent lookups.
            self.invalidate_all_metadata_cache();
            self.invalidate_allocator_summaries();
        }
        if fast.present() {
            let mut checkpointed = false;
            self.txn_acquire();
            let result = self.run_journaled_inner(|m| fast.apply(m, &log, &jsb), |m, blocks| {
                let seq = m.publish_metadata(blocks, Some(end))?;
                m.checkpoint_pending()?;
                checkpointed = true;
                Ok(seq)
            });
            self.txn_release();
            result?;
            if checkpointed { return Ok(Some(stats)); }
        }
        if jsb.needs_recovery() {
            // Skip the first uncommitted sequence when restarting this log.
            let end = jsb.sequence.wrapping_add(stats.txns_replayed);
            self.mark_journal_clean_seq(&log, &jsb, end.wrapping_add(1), || stats.blocks_applied as usize)?;
        }
        Ok(Some(stats))
    }

    /// Order all home writes before retirement and set the next log sequence.
    /// # C: O(1) device barrier and journal-superblock I/O
    pub(crate) fn mark_journal_clean_seq(&self, log: &ExtentLogReader, jsb: &JournalSuperblock,
                                         next_seq: u32, blocks: impl FnOnce() -> usize) -> Result<(), MountError>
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
