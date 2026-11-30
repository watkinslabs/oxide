use super::*;
use super::super::block_header::{BlockHeader, BlockType};
use super::super::descriptor::{TAG_FLAG_LAST, TAG_FLAG_SAME_UUID};

/// Hosted JournalLogReader backed by a Vec<Vec<u8>> (one
/// entry per journal block index).
struct MemJournal { blocks: std::vec::Vec<std::vec::Vec<u8>> }
impl JournalLogReader for MemJournal {
    fn read_journal_block(&self, jblk: u32) -> Result<std::vec::Vec<u8>, ReplayError> {
        self.blocks.get(jblk as usize).cloned().ok_or(ReplayError::BlockIo)
    }
}

use sync::TaskList;
use block::MemDisk;
use alloc::sync::Arc;

fn make_descriptor(seq: u32, target_blk: u64, bs: usize) -> std::vec::Vec<u8> {
    let mut b = std::vec![0u8; bs];
    BlockHeader { block_type: BlockType::Descriptor, sequence: seq }.write_to(&mut b);
    // One tag: target_blk, LAST | SAME_UUID (no UUID payload).
    // Since this is the first tag of the txn, real JBD2 emits
    // a UUID; for our test we set SAME_UUID upfront so our
    // parser doesn't try to consume 16 bytes of UUID.
    let off = 12;
    b[off..off+4].copy_from_slice(&(target_blk as u32).to_be_bytes());
    b[off+4..off+8].copy_from_slice(&(TAG_FLAG_SAME_UUID | TAG_FLAG_LAST).to_be_bytes());
    b
}

fn make_commit(seq: u32, bs: usize) -> std::vec::Vec<u8> {
    let mut b = std::vec![0u8; bs];
    BlockHeader { block_type: BlockType::Commit, sequence: seq }.write_to(&mut b);
    b
}

fn make_revoke(seq: u32, target_blk: u32, bs: usize) -> std::vec::Vec<u8> {
    let mut b = std::vec![0u8; bs];
    BlockHeader { block_type: BlockType::Revoke, sequence: seq }.write_to(&mut b);
    b[12..16].copy_from_slice(&20u32.to_be_bytes());
    b[16..20].copy_from_slice(&target_blk.to_be_bytes());
    b
}

fn make_data(byte: u8, bs: usize) -> std::vec::Vec<u8> { std::vec![byte; bs] }

fn make_journal_sb(start: u32, sequence: u32, bs: u32, maxlen: u32) -> JournalSuperblock {
    JournalSuperblock {
        block_type: 4,
        block_size: bs, maxlen, fc_blocks: 0, first: 1, sequence, start,
        feature_compat: 0, feature_incompat: 0, feature_ro: 0, uuid: [0u8; 16],
        checksum_type: 0,
    }
}

#[test]
fn replay_no_recovery_when_clean() {
    let bs = 1024usize;
    let blocks = std::vec![make_data(0, bs)];
    let j = MemJournal { blocks };
    let disk: Arc<MemDisk<TaskList>> = MemDisk::new(bs as u32, 16);
    let sb = make_journal_sb(0, 1, bs as u32, 16);
    let stats = replay(&j, &*disk, &sb).unwrap();
    assert_eq!(stats.txns_replayed, 0);
}

#[test]
fn replay_one_txn_writes_to_target() {
    let bs = 1024usize;
    // journal: [sb_pad, descriptor, data, commit]
    let mut blocks = std::vec::Vec::new();
    blocks.push(make_data(0, bs));                             // index 0 (would be SB; never read)
    blocks.push(make_descriptor(5, 7, bs));                    // index 1
    blocks.push(make_data(0xAB, bs));                          // index 2 (data for blk 7)
    blocks.push(make_commit(5, bs));                           // index 3
    blocks.push(make_data(0, bs));
    let j = MemJournal { blocks };
    let disk: Arc<MemDisk<TaskList>> = MemDisk::new(bs as u32, 16);
    let sb = make_journal_sb(1, 5, bs as u32, 16);
    let stats = replay(&j, &*disk, &sb).unwrap();
    assert_eq!(stats.txns_replayed, 1);
    assert_eq!(stats.blocks_applied, 1);
    // Verify target block 7 now has 0xAB.
    let mut req = BlockRequest::new_read(7, 1, bs as u32);
    disk.submit_sync(&mut req).unwrap();
    assert_eq!(req.buffer[0], 0xAB);
}

#[test]
fn later_transaction_survives_earlier_revoke_across_tid_wrap() {
    let bs = 1024usize;
    let old = u32::MAX;
    let new = 0;
    let blocks = std::vec![
        make_data(0, bs),
        make_descriptor(old, 7, bs),
        make_data(0xAA, bs),
        make_revoke(old, 7, bs),
        make_commit(old, bs),
        make_descriptor(new, 7, bs),
        make_data(0xBB, bs),
        make_commit(new, bs),
        make_data(0, bs),
    ];
    let j = MemJournal { blocks };
    let disk: Arc<MemDisk<TaskList>> = MemDisk::new(bs as u32, 16);
    let sb = make_journal_sb(1, old, bs as u32, 16);
    let stats = replay(&j, &*disk, &sb).unwrap();
    assert_eq!(stats.txns_replayed, 2);
    assert_eq!(stats.blocks_applied, 1, "revoke covers its txn, not a later one");
    let mut req = BlockRequest::new_read(7, 1, bs as u32);
    disk.submit_sync(&mut req).unwrap();
    assert_eq!(req.buffer[0], 0xBB);
}

fn revoked_write(committed: bool) -> (MemJournal, JournalSuperblock) {
    let bs = 1024;
    let mut blocks = std::vec![make_data(0, bs), make_descriptor(7, 11, bs),
        make_data(0xA7, bs), make_commit(7, bs), make_revoke(8, 11, bs)];
    if committed { blocks.push(make_commit(8, bs)); }
    blocks.push(make_data(0, bs));
    let sb = make_journal_sb(1, 7, bs as u32, blocks.len() as u32);
    (MemJournal { blocks }, sb)
}

#[test]
fn a_revoke_only_supersedes_the_previous_commit_after_its_own_commit() {
    for committed in [false, true] {
        let (log, sb) = revoked_write(committed);
        let disk: Arc<MemDisk<TaskList>> = MemDisk::new(sb.block_size, 16);
        let stats = replay(&log, &*disk, &sb).unwrap();
        let mut req = BlockRequest::new_read(11, 1, sb.block_size);
        disk.submit_sync(&mut req).unwrap();
        assert_eq!(stats.revokes, u32::from(committed));
        assert_eq!(stats.txns_replayed, if committed { 2 } else { 1 });
        assert_eq!(req.buffer, make_data(if committed { 0 } else { 0xA7 }, sb.block_size as usize));
    }
}

#[test]
fn media_errors_survive_all_three_recovery_passes() {
    use core::cell::Cell;
    struct FailingLog { log: MemJournal, block: u32, fail_read: u32, reads: Cell<u32> }
    impl JournalLogReader for FailingLog {
        fn read_journal_block(&self, block: u32) -> Result<Vec<u8>, ReplayError> {
            if block == self.block {
                self.reads.set(self.reads.get() + 1);
                if self.reads.get() == self.fail_read { return Err(ReplayError::BlockIo); }
            }
            self.log.read_journal_block(block)
        }
    }
    for (block, fail_read) in [(4, 1), (4, 2), (3, 3), (6, 1)] {
        let (log, sb) = revoked_write(true);
        let fail = FailingLog { log, block, fail_read, reads: Cell::new(0) };
        let disk: Arc<MemDisk<TaskList>> = MemDisk::new(sb.block_size, 16);
        assert_eq!(replay(&fail, &*disk, &sb), Err(ReplayError::BlockIo), "block {block} read {fail_read}");
        assert_eq!(fail.reads.get(), fail_read);
    }
}

#[test]
fn full_transaction_wraps_before_fast_commit_blocks() {
    let size = 1024;
    let mut sb = make_journal_sb(5, 105, size, 10);
    sb.fc_blocks = 3;
    let cursor = crate::jbd2::LogCursor::new(sb.start, sb.first, sb.full_log_end(), sb.sequence);
    assert_eq!(cursor.usable(), 6);
    let mut blocks = std::vec![std::vec![0; size as usize]; 7];
    blocks[5] = make_descriptor(105, 2, size as usize);
    blocks[6] = make_data(0x59, size as usize);
    blocks[1] = make_commit(105, size as usize);
    let disk: Arc<MemDisk<TaskList>> = MemDisk::new(512, 32);
    let stats = replay(&MemJournal { blocks }, &*disk, &sb).unwrap();
    assert_eq!((stats.txns_replayed, stats.blocks_applied), (1, 1));
}
