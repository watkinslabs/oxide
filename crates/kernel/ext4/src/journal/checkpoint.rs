//! JBD2 home-block checkpoint ownership.
//!
//! The commit owner makes the journal record durable and retains the staged
//! home blocks here. The periodic flusher owns copying them to filesystem
//! LBAs; an explicit durability caller waits for the same owner to finish.

extern crate alloc;

use alloc::vec::Vec;
use alloc::collections::BTreeMap;

use crate::jbd2::{JournalLogReader, StagedBlock};
use crate::mount::{Mount, MountError};

/// One committed transaction retained until all of its home blocks have been
/// written and the journal superblock can be advanced past it.
pub(crate) struct PendingCheckpoint {
    pub(crate) staged: BTreeMap<u64, StagedBlock>,
    pub(crate) seq: u32,
    /// Logical fast-tail record rather than a full physical redo transaction.
    pub(crate) fast: bool,
}

/// Move staged home images into the checkpoint's ordered owner without the
/// `BTreeMap::from_iter` bulk builder.
///
/// Rust's bulk builder first stable-sorts a temporary vector. On the 16 KiB
/// ARM task stack that recursive sort sat below journal emission, virtio DMA
/// mapping and PMM allocation and crossed the guard page. Incremental insert
/// preserves the same ordered, last-image-wins map without adding a second
/// staging/sort stack to the publication path.
/// # C: O(N log N)
pub(crate) fn checkpoint_blocks(
    staged: impl IntoIterator<Item = StagedBlock>,
) -> BTreeMap<u64, StagedBlock> {
    let mut blocks = BTreeMap::new();
    for block in staged { blocks.insert(block.target_lba, block); }
    blocks
}

impl Mount {
    /// Complete the retained transaction while the caller owns the mount
    /// transaction gate. The pending value is restored on any I/O failure so
    /// a later checkpoint pass can retry it without falsely advancing the log
    /// tail.
    /// # C: O(N staged) target I/O + one barrier
    pub(crate) fn checkpoint_pending(&self) -> Result<(), MountError> {
        let pending = {
            let mut s = self.state.lock();
            if s.pending_checkpoints.is_empty() { return Ok(()); }
            core::mem::take(&mut s.pending_checkpoints)
        };
        let last_seq = pending.last().map(|p| p.seq).unwrap_or(0);
        let result = self.checkpoint_staged(&pending, last_seq);
        if let Err(error) = result {
            self.filesystem_error(error, crate::mount::ErrorPhase::Checkpoint, crate::mount::ErrorDisposition::Abort);
            // A commit can publish a newer transaction while this pass is
            // writing home blocks. Putting the taken list back by assignment
            // drops that one, and the log space it accounts for is never
            // reclaimed -- the occupancy keeps climbing until a transaction is
            // refused for room the journal has. Restore in sequence order.
            let mut state = self.state.lock();
            let arrived = core::mem::take(&mut state.pending_checkpoints);
            state.pending_checkpoints = pending;
            state.pending_checkpoints.extend(arrived);
        } else {
            {
                let mut state = self.state.lock();
                for transaction in &pending { state.release_checkpoint_metadata(transaction.staged.values()); }
                state.journal_cursor = None;
                state.journal_used = 0;
            }
        }
        result
    }

    /// Checkpoint from the periodic owner. It takes the same transaction gate
    /// as mutators, which orders an older home write before a newer transaction
    /// can modify the same filesystem block.
    /// # C: O(N staged) target I/O + one barrier
    pub(crate) fn checkpoint_pending_background(&self) -> Result<(), MountError> {
        // The periodic owner must not sleep behind a mutator's transaction.
        // Linux's checkpoint worker yields to active buffer owners and is
        // called again on the next pass; sleeping here turns home writeback
        // into a mount-wide stop-the-world pause.
        if !self.try_txn_acquire_current() { return Ok(()); }
        let result = self.checkpoint_pending();
        self.txn_release();
        result
    }

    fn checkpoint_staged(&self, pending: &[PendingCheckpoint], last_seq: u32) -> Result<(), MountError> {
        let log = super::JournalLog::build(self)?;
        let sb_bytes = log.read_journal_block(0).map_err(|_| MountError::BlockIo)?;
        let jsb = super::JournalSuperblock::parse(&sb_bytes)
            .map_err(super::map_journal_superblock_error)?;
        // A pending in-memory transaction is only eligible for checkpoint
        // after its dirty journal superblock is visible. A clean superblock
        // here means the journal publication and the in-memory handoff have
        // diverged; silently returning success would make checkpoint_pending
        // discard the only remaining home-block copy. Preserve the pending
        // value and surface the invariant violation instead.
        ensure_checkpoint_recorded(jsb.needs_recovery())?;

        #[cfg(feature = "debug-fsync-latency")]
        let started_ns = crate::fsync_latency::now_ns();
        let staged = coalesce_checkpoint_blocks(&pending);
        self.apply_staged_to_target(staged)?;
        #[cfg(feature = "debug-fsync-latency")]
        crate::fsync_latency::report(b"target-write", started_ns,
            pending.iter().map(|p| p.staged.len() as u64).sum());

        // The transaction gate retains this journal view through home writes
        // and tail retirement; rebuilding its inode mapping here is redundant.
        self.mark_journal_clean_seq(&log, &jsb, last_seq.wrapping_add(1),
            || pending.iter().map(|transaction| transaction.staged.len() as u64).sum())
    }
}

/// The checkpoint owner must never retire an in-memory transaction whose
/// journal record is not present on the device. # C: O(1)
fn ensure_checkpoint_recorded(needs_recovery: bool) -> Result<(), MountError> {
    if needs_recovery { Ok(()) } else { Err(MountError::BlockIo) }
}

/// Keep only the newest home-image for each target block across committed
/// transactions. The journal retains transaction order for recovery, but the
/// checkpoint owner has the same single-buffer ownership Linux uses: once a
/// block is dirtied again, an older checkpoint copy must not be written home
/// separately. Borrow immutable retained images rather than copying payloads
/// before deduplication. Sorting by target lets the device writer coalesce adjacent
/// home blocks into larger requests.
fn coalesce_checkpoint_blocks(pending: &[PendingCheckpoint]) -> Vec<&StagedBlock> {
    let mut latest = BTreeMap::new();
    for transaction in pending {
        for block in transaction.staged.values() {
            latest.insert(block.target_lba, block);
        }
    }
    latest.into_values().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn block(target_lba: u64, byte: u8) -> StagedBlock {
        StagedBlock { target_lba, data: alloc::vec![byte; 4] }
    }

    #[test]
    fn checkpoint_keeps_newest_image_for_repeated_home_block() {
        let pending = [
            PendingCheckpoint { staged: [block(20, 1), block(22, 3)].into_iter().map(|b| (b.target_lba, b)).collect(), seq: 1, fast: false },
            PendingCheckpoint { staged: [block(20, 2), block(21, 4)].into_iter().map(|b| (b.target_lba, b)).collect(), seq: 2, fast: false },
        ];
        let staged = coalesce_checkpoint_blocks(&pending);
        assert_eq!(staged.iter().map(|b| b.target_lba).collect::<Vec<_>>(), [20, 21, 22]);
        assert_eq!(staged[0].data, alloc::vec![2; 4]);
        assert_eq!(staged[1].data, alloc::vec![4; 4]);
        assert_eq!(staged[2].data, alloc::vec![3; 4]);
        assert_eq!(staged[0].data.as_ptr(), pending[1].staged[&20].data.as_ptr());
        assert_eq!(staged[1].data.as_ptr(), pending[1].staged[&21].data.as_ptr());
        assert_eq!(staged[2].data.as_ptr(), pending[0].staged[&22].data.as_ptr());
    }

    #[test]
    fn checkpoint_empty_input_stays_empty() {
        assert!(coalesce_checkpoint_blocks(&[]).is_empty());
    }

    #[test]
    fn checkpoint_builder_orders_large_input_and_keeps_the_last_image() {
        let mut staged: Vec<_> = (0..512).rev().map(|lba| block(lba, 1)).collect();
        staged.push(block(200, 9));
        let blocks = checkpoint_blocks(staged);
        assert_eq!(blocks.len(), 512);
        assert_eq!(blocks.keys().copied().collect::<Vec<_>>(), (0..512).collect::<Vec<_>>());
        assert_eq!(blocks[&200].data, alloc::vec![9; 4]);
    }

    #[test]
    fn clean_journal_cannot_retire_a_pending_checkpoint() {
        assert_eq!(ensure_checkpoint_recorded(false), Err(MountError::BlockIo));
        assert_eq!(ensure_checkpoint_recorded(true), Ok(()));
    }
}

#[cfg(test)]
#[path = "tests/checkpoint_reader.rs"]
mod reader_tests;
