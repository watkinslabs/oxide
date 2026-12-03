//! P7b-06 integration: open a real journaled ext4 image, parse
//! its journal SB via Mount::recover_journal. Image is built
//! clean by mkfs.ext4, so replay is a no-op (s_start = 0); the
//! test verifies the parser can locate + decode the journal SB
//! through the journal inode's extents.

extern crate alloc;
mod common;
use alloc::sync::Arc;

use block::{BlockDevice, BlockOp, BlockRequest, MemDisk};
use sync::TaskList;
use common::crash::{CrashDisk, CrashPoint};

const IMAGE: &[u8] = include_bytes!("mini-j.img");
const SECTOR: u32 = 512;

fn build_disk() -> Arc<dyn BlockDevice> {
    let cap = (IMAGE.len() as u64) / (SECTOR as u64);
    let disk: Arc<MemDisk<TaskList>> = MemDisk::new(SECTOR, cap);
    let mut req = BlockRequest {
        op: BlockOp::Write, start_block: 0, len_blocks: cap as u32,
        buffer: IMAGE.to_vec(), ..Default::default() };
    disk.submit_sync(&mut req).unwrap();
    disk
}

fn read_fs_block(disk: &Arc<dyn BlockDevice>, lba: u64, block_size: usize) -> std::vec::Vec<u8> {
    let mut req = BlockRequest::new_read(
        lba * block_size as u64 / SECTOR as u64,
        (block_size / SECTOR as usize) as u32,
        SECTOR,
    );
    disk.submit_sync(&mut req).unwrap();
    req.buffer
}

fn write_fs_block(disk: &Arc<dyn BlockDevice>, lba: u64, data: &[u8]) {
    let mut req = BlockRequest::new_write(
        lba * data.len() as u64 / SECTOR as u64,
        (data.len() / SECTOR as usize) as u32,
        data.to_vec(),
    );
    disk.submit_sync(&mut req).unwrap();
}

#[test]
fn journaled_image_mounts_clean() {
    let disk = build_disk();
    let m = ext4::Mount::open(disk).unwrap();
    assert!(m.sb.has_extents());
    assert_ne!(m.sb.journal_inum, 0, "image has a journal inode (s_journal_inum)");
    // recover_journal() returns None for a clean log (INCOMPAT_RECOVER off).
    // Calling it must not error.
    let _ = m.recover_journal().unwrap();
}

#[test]
fn run_journaled_collects_metadata_writes_into_one_txn() {
    let disk = build_disk();
    let m = ext4::Mount::open(disk.clone()).unwrap();
    let bs = m.sb.block_size as usize;
    let payload_a = std::vec![0xAA; bs];
    let payload_b = std::vec![0xBB; bs];
    m.run_journaled(ext4::JournalCredits::new(2, 0), |mm| {
        mm.metadata_write(120 * (bs as u64), &payload_a)?;
        mm.metadata_write(121 * (bs as u64), &payload_b)?;
        Ok(())
    }).unwrap();
    drop(m);
    for (lba, want) in [(120u64, &payload_a), (121u64, &payload_b)] {
        let mut req = block::BlockRequest::new_read(
            lba * (bs as u64) / 512, (bs / 512) as u32, 512,
        );
        disk.submit_sync(&mut req).unwrap();
        assert_eq!(&req.buffer[..bs], &want[..], "LBA {} matches", lba);
    }
}

#[test]
fn shadow_buffer_lets_subsequent_reads_see_staged_bytes() {
    // P7b-08: inside a run_journaled scope, a second metadata_write
    // to a block whose first write is still staged must see the
    // first write's bytes (so RMW within an op composes correctly).
    let disk = build_disk();
    let m = ext4::Mount::open(disk).unwrap();
    let bs = m.sb.block_size as usize;
    let lba = 130u64;
    m.run_journaled(ext4::JournalCredits::new(1, 0), |mm| {
        // Stage block: first half = 0xCC.
        let mut buf = std::vec![0u8; bs];
        for b in &mut buf[..bs/2] { *b = 0xCC; }
        mm.metadata_write(lba * (bs as u64), &buf)?;
        // Read back inside the scope — must see the staged bytes.
        let got = mm.read_meta_byte_range(lba * (bs as u64), bs)?;
        assert_eq!(got[0], 0xCC);
        assert_eq!(got[bs/2], 0);
        // RMW: overlay second half = 0xDD.
        let mut overlay = std::vec![0u8; bs/2];
        for b in &mut overlay { *b = 0xDD; }
        mm.metadata_write(lba * (bs as u64) + (bs as u64 / 2), &overlay)?;
        let got2 = mm.read_meta_byte_range(lba * (bs as u64), bs)?;
        assert_eq!(got2[0],     0xCC, "first half preserved across RMW");
        assert_eq!(got2[bs/2],  0xDD, "second half overlaid");
        Ok(())
    }).unwrap();
}

#[test]
fn create_file_public_entry_is_atomic() {
    // The public creator admits its full allocation/publication lifetime.
    // Bitmap, inode and namespace metadata share that operation's transaction.
    let disk = build_disk();
    let m = ext4::Mount::open(disk.clone()).unwrap();
    let n = m.create_file(2, b"atomic", 0o644, 0, 0).unwrap();
    assert!(n > 0);
    m.commit_batch().expect("explicit low-level durability boundary");
    // Re-open: file is visible (transaction committed).
    drop(m);
    let m2 = ext4::Mount::open(disk).unwrap();
    let got = m2.lookup_path(b"/atomic").unwrap();
    assert_eq!(got, n);
}

#[test]
fn commit_metadata_routes_through_journal() {
    // Build a small staged transaction and round-trip through
    // Mount::commit_metadata. The same bytes must land at the
    // target LBA, and (since we're simulating commit) the journal
    // SB s_start should return to 0.
    let disk = build_disk();
    let m = ext4::Mount::open(disk.clone()).unwrap();
    let bs = m.sb.block_size as usize;
    // Pick a non-critical fs block (block 100 — well past the
    // GDT/bitmaps/inode-tables for this layout).
    let target_lba = 100u64;
    let payload = std::vec![0xFA; bs];
    let staged = std::vec![ext4::StagedBlock { target_lba, data: payload.clone() }];
    let seq = m.commit_metadata(staged).unwrap();
    let _ = seq;  // any non-error sequence is fine
    // Re-open + read block 100 directly via a 1-block BlockRequest.
    drop(m);
    let mut req = block::BlockRequest::new_read(target_lba * (bs as u64) / 512, (bs / 512) as u32, 512);
    disk.submit_sync(&mut req).unwrap();
    let mut out = std::vec::Vec::new();
    out.extend_from_slice(&req.buffer[..bs]);
    assert_eq!(out, payload, "committed block landed at target LBA");
}

#[test]
fn journal_inode_failure_does_not_bypass_write_ahead_logging() {
    let disk = build_disk();
    let m = ext4::Mount::open(disk.clone()).unwrap();
    let bs = m.sb.block_size as usize;
    let target_lba = 101u64;
    let before = read_fs_block(&disk, target_lba, bs);
    m.fail_next_inode_read_for_tests();
    let result = m.commit_metadata(vec![ext4::StagedBlock {
        target_lba,
        data: vec![0x5C; bs],
    }]);
    assert!(result.is_err(), "a journal read failure must reach the caller");
    assert_eq!(read_fs_block(&disk, target_lba, bs), before,
        "failed journal setup must not write metadata directly home");
}

#[test]
fn checksum_v2_v3_recovery_precedes_writable_format_negotiation() {
    use ext4::jbd2::{checksum::{self, ChecksumMode}, descriptor::DescriptorIter};
    use ext4::jbd2::superblock::{JournalSuperblock, JBD2_INCOMPAT_CSUM_V2, JBD2_INCOMPAT_CSUM_V3};
    for (mode, feature) in [(ChecksumMode::V2, JBD2_INCOMPAT_CSUM_V2), (ChecksumMode::V3, JBD2_INCOMPAT_CSUM_V3)] {
        let disk = build_disk();
        let mut raw = read_fs_block(&disk, 32, 1024);
        raw[0x28..0x2c].copy_from_slice(&feature.to_be_bytes());
        raw[0x50] = checksum::JBD2_CRC32C_CHKSUM;
        raw[0x1c..0x20].copy_from_slice(&1u32.to_be_bytes());
        assert!(checksum::stamp_zeroed_word(0xFFFF_FFFF, &mut raw, checksum::SUPERBLOCK_CHECKSUM_OFFSET));
        let retained = JournalSuperblock::parse(&raw).unwrap();
        let staged = [ext4::StagedBlock { target_lba: 120, data: std::vec![0xD3; 1024] }];
        let mut blocks = std::vec::Vec::new();
        ext4::jbd2::emit::emit_transaction_for(retained.sequence, &staged, 1024, false, &retained.uuid, mode,
            |block| { blocks.push(block.to_vec()); Ok::<(), ()>(()) }).unwrap();
        assert_eq!(blocks.len(), 3);
        let seed = checksum::checksum_seed(&retained.uuid);
        assert!(checksum::verify_zeroed_word(seed, &blocks[0], 1020));
        let tag = DescriptorIter::with_checksum(&blocks[0][12..1020], false, mode).next().unwrap().tag;
        let actual = checksum::data_checksum(seed, retained.sequence, &blocks[1]);
        assert_eq!(tag.checksum, if mode == ChecksumMode::V2 { u32::from(actual as u16) } else { actual });
        assert!(checksum::verify_zeroed_word(seed, &blocks[2], checksum::COMMIT_CHECKSUM_OFFSET));
        write_fs_block(&disk, 32, &raw);
        for (lba, bytes) in [33, 35, 36].into_iter().zip(&blocks) { write_fs_block(&disk, lba, bytes); }
        let mut superblock = read_fs_block(&disk, 1, 1024);
        assert!(!ext4::Superblock::parse(&superblock).unwrap().has_metadata_csum());
        let flags = u32::from_le_bytes(superblock[0x60..0x64].try_into().unwrap()) | ext4::superblock::INCOMPAT_RECOVER;
        superblock[0x60..0x64].copy_from_slice(&flags.to_le_bytes());
        write_fs_block(&disk, 1, &superblock);
        let mounted = ext4::Mount::open(disk.clone()).unwrap();
        assert_eq!(read_fs_block(&disk, 120, 1024), staged[0].data, "retained format must replay first");
        let negotiated = JournalSuperblock::parse(&read_fs_block(&disk, 32, 1024)).unwrap();
        assert_eq!(negotiated.start, 0);
        assert_eq!(negotiated.checksum_mode(), ChecksumMode::None,
            "first writable mount applies this filesystem's checksum default after replay");
        mounted.commit_metadata(std::vec![ext4::StagedBlock { target_lba: 120, data: std::vec![0xB5; 1024] }]).unwrap();
        assert_eq!(read_fs_block(&disk, 120, 1024), std::vec![0xB5; 1024]);
        assert_eq!(JournalSuperblock::parse(&read_fs_block(&disk, 32, 1024)).unwrap().start, 0);
    }
}

#[test]
fn full_batch_commits_across_multiple_descriptors() {
    let disk = build_disk();
    let m = ext4::Mount::open(disk.clone()).unwrap();
    let bs = m.sb.block_size as usize;
    let first = 1200u64;
    let staged: std::vec::Vec<_> = (0..512u64)
        .map(|i| ext4::StagedBlock {
            target_lba: first + i,
            data: std::vec![(i % 251) as u8; bs],
        })
        .collect();
    m.commit_metadata(staged).unwrap();
    for i in [0u64, 123, 124, 511] {
        let mut req = BlockRequest::new_read(
            (first + i) * bs as u64 / SECTOR as u64,
            (bs / SECTOR as usize) as u32,
            SECTOR,
        );
        disk.submit_sync(&mut req).unwrap();
        assert_eq!(req.buffer[0], (i % 251) as u8, "target index {i}");
    }
}

#[test]
fn journaled_image_supports_writes() {
    // Even with a journal present + recover support running, the
    // ext4 RW path (alloc_block + create_file + …) must continue
    // to work. Replay is no-op, then we exercise the live writes.
    let disk = build_disk();
    let m = ext4::Mount::open(disk).unwrap();
    let n = m.create_file(2, b"jt.bin", 0o644, 0, 0).unwrap();
    let bs = m.sb.block_size as usize;
    m.append_block(n, &std::vec![0xEE; bs]).unwrap();
    let inode = m.read_inode(n).unwrap();
    assert_eq!(inode.size, bs as u64);
    let blk = m.read_file_block(&inode, 0).unwrap();
    assert_eq!(blk, std::vec![0xEE; bs]);
}

#[test]
fn checkpoint_reaches_home_before_clean_marker() {
    let disk = CrashDisk::new(IMAGE, SECTOR);
    let dev: Arc<dyn BlockDevice> = disk.clone();
    let m = ext4::Mount::open(dev).unwrap();
    let bs = m.sb.block_size as usize;
    let jsb_sector = 32 * (bs as u64) / u64::from(SECTOR);
    let target_lba = 100u64;
    let payload = alloc::vec![0xA7; bs];
    disk.arm(jsb_sector, CrashPoint::AfterCheckpoint);
    let result = m.commit_metadata(alloc::vec![ext4::StagedBlock {
        target_lba, data: payload.clone(),
    }]);
    assert!(result.is_ok(), "clean-marker loss is not a transaction failure: {result:?}");
    assert!(disk.crashed(), "power cut must occur at the clean marker");
    let crashed = disk.snapshot();
    let off = target_lba as usize * bs;
    assert_eq!(&crashed[off..off + bs], &payload[..], "home write precedes clean marker");
    let reopened = ext4::Mount::open(disk).unwrap();
    let recovered = reopened.read_meta_byte_range(target_lba * bs as u64, bs).unwrap();
    assert_eq!(recovered, payload, "recovery preserves the already-checkpointed home image");
}

#[test]
fn partial_checkpoint_replays_all_home_blocks() {
    let disk = CrashDisk::new(IMAGE, SECTOR);
    let dev: Arc<dyn BlockDevice> = disk.clone();
    let m = ext4::Mount::open(dev).unwrap();
    let bs = m.sb.block_size as usize;
    let jsb_sector = 32 * (bs as u64) / u64::from(SECTOR);
    let first = 100u64;
    let one = alloc::vec![0xB1; bs];
    let two = alloc::vec![0xB2; bs];
    disk.arm(jsb_sector, CrashPoint::AfterFirstHome);
    let result = m.commit_metadata(alloc::vec![
        ext4::StagedBlock { target_lba: first, data: one.clone() },
        ext4::StagedBlock { target_lba: first + 1, data: two.clone() },
    ]);
    assert!(result.is_ok(), "checkpoint interruption is not a transaction error: {result:?}");
    assert!(disk.crashed(), "power cut must occur during the home checkpoint");
    let reopened = ext4::Mount::open(disk).unwrap();
    assert_eq!(reopened.read_meta_byte_range(first * bs as u64, bs).unwrap(), one);
    assert_eq!(reopened.read_meta_byte_range((first + 1) * bs as u64, bs).unwrap(), two);
}

#[test]
fn before_publish_does_not_leave_replayable_metadata() {
    let disk = CrashDisk::new(IMAGE, SECTOR);
    let dev: Arc<dyn BlockDevice> = disk.clone();
    let m = ext4::Mount::open(dev.clone()).unwrap();
    let bs = m.sb.block_size as usize;
    let jsb_sector = 32 * (bs as u64) / u64::from(SECTOR);
    let target = 102u64;
    let before = read_fs_block(&dev, target, bs);

    disk.arm(jsb_sector, CrashPoint::BeforePublish);
    let result = m.commit_metadata(alloc::vec![ext4::StagedBlock {
        target_lba: target,
        data: alloc::vec![0xC9; bs],
    }]);
    assert!(result.is_ok() || disk.crashed(),
        "pre-publish power cut may surface as the interrupted transaction: {result:?}");
    assert!(disk.crashed(), "power cut must occur at the publish boundary");

    let crashed = disk.snapshot();
    let off = target as usize * bs;
    assert_eq!(&crashed[off..off + bs], &before[..],
        "an unpublished transaction never reaches its home block");
    drop(m);

    let reopened = ext4::Mount::open(disk).unwrap();
    assert_eq!(reopened.read_meta_byte_range(target * bs as u64, bs).unwrap(), before,
        "remount does not replay an unpublished transaction");
}

#[test]
fn before_commit_does_not_publish_an_uncommitted_body() {
    let disk = CrashDisk::new(IMAGE, SECTOR);
    let dev: Arc<dyn BlockDevice> = disk.clone();
    let m = ext4::Mount::open(dev.clone()).unwrap();
    let bs = m.sb.block_size as usize;
    let jsb_sector = 32 * (bs as u64) / u64::from(SECTOR);
    let target = 103u64;
    let before = read_fs_block(&dev, target, bs);

    disk.arm(jsb_sector, CrashPoint::BeforeCommit);
    let result = m.commit_metadata(alloc::vec![ext4::StagedBlock {
        target_lba: target,
        data: alloc::vec![0xD7; bs],
    }]);
    assert!(result.is_ok() || disk.crashed(),
        "commit interruption may surface as the interrupted transaction: {result:?}");
    assert!(disk.crashed(), "power cut must occur at the commit request");
    drop(m);

    let reopened = ext4::Mount::open(disk).unwrap();
    assert_eq!(reopened.read_meta_byte_range(target * bs as u64, bs).unwrap(), before,
        "a body without a durable commit record is not replayable");
}

#[test]
fn after_commit_before_publish_is_not_replayed() {
    let disk = CrashDisk::new(IMAGE, SECTOR);
    let dev: Arc<dyn BlockDevice> = disk.clone();
    let m = ext4::Mount::open(dev.clone()).unwrap();
    let bs = m.sb.block_size as usize;
    let jsb_sector = 32 * (bs as u64) / u64::from(SECTOR);
    let target = 104u64;
    let before = read_fs_block(&dev, target, bs);

    disk.arm(jsb_sector, CrashPoint::AfterCommit);
    let result = m.commit_metadata(alloc::vec![ext4::StagedBlock {
        target_lba: target,
        data: alloc::vec![0xE8; bs],
    }]);
    assert!(result.is_ok() || disk.crashed(),
        "commit interruption may surface as the interrupted transaction: {result:?}");
    assert!(disk.crashed(), "power cut must occur after the commit request");
    drop(m);

    let reopened = ext4::Mount::open(disk).unwrap();
    assert_eq!(reopened.read_meta_byte_range(target * bs as u64, bs).unwrap(), before,
        "a committed but unpublished transaction is not replayable");
}

#[test]
fn partial_commit_record_is_not_replayed() {
    let disk = CrashDisk::new(IMAGE, SECTOR);
    let dev: Arc<dyn BlockDevice> = disk.clone();
    let m = ext4::Mount::open(dev.clone()).unwrap();
    let bs = m.sb.block_size as usize;
    let jsb_sector = 32 * (bs as u64) / u64::from(SECTOR);
    let target = 108u64;
    let before = read_fs_block(&dev, target, bs);

    disk.arm(jsb_sector, CrashPoint::AfterFirstCommitBlock);
    let result = m.commit_metadata(alloc::vec![ext4::StagedBlock {
        target_lba: target,
        data: alloc::vec![0xE9; bs],
    }]);
    assert!(result.is_ok() || disk.crashed(),
        "partial commit interruption may surface as the interrupted transaction: {result:?}");
    assert!(disk.crashed(), "power cut must occur during the commit record");
    drop(m);

    let reopened = ext4::Mount::open(disk).unwrap();
    assert_eq!(reopened.read_meta_byte_range(target * bs as u64, bs).unwrap(), before,
        "a torn commit record is not replayable");
}

#[test]
fn before_descriptor_does_not_publish_a_transaction_body() {
    let disk = CrashDisk::new(IMAGE, SECTOR);
    let dev: Arc<dyn BlockDevice> = disk.clone();
    let m = ext4::Mount::open(dev.clone()).unwrap();
    let bs = m.sb.block_size as usize;
    let jsb_sector = 32 * (bs as u64) / u64::from(SECTOR);
    let target = 105u64;
    let before = read_fs_block(&dev, target, bs);

    disk.arm(jsb_sector, CrashPoint::BeforeDescriptor);
    let result = m.commit_metadata(alloc::vec![ext4::StagedBlock {
        target_lba: target,
        data: alloc::vec![0xF1; bs],
    }]);
    assert!(result.is_ok() || disk.crashed(),
        "descriptor interruption may surface as the interrupted transaction: {result:?}");
    assert!(disk.crashed(), "power cut must occur at the descriptor request");
    drop(m);

    let reopened = ext4::Mount::open(disk).unwrap();
    assert_eq!(reopened.read_meta_byte_range(target * bs as u64, bs).unwrap(), before,
        "a transaction with no durable descriptor cannot be replayed");
}

#[test]
fn partial_descriptor_body_without_commit_is_not_replayed() {
    let disk = CrashDisk::new(IMAGE, SECTOR);
    let dev: Arc<dyn BlockDevice> = disk.clone();
    let m = ext4::Mount::open(dev.clone()).unwrap();
    let bs = m.sb.block_size as usize;
    let jsb_sector = 32 * (bs as u64) / u64::from(SECTOR);
    let target = 106u64;
    let before = read_fs_block(&dev, target, bs);

    disk.arm(jsb_sector, CrashPoint::AfterFirstDescriptorBlock);
    let result = m.commit_metadata(alloc::vec![ext4::StagedBlock {
        target_lba: target,
        data: alloc::vec![0xF6; bs],
    }]);
    assert!(result.is_ok() || disk.crashed(),
        "partial journal-body interruption may surface as the interrupted transaction: {result:?}");
    assert!(disk.crashed(), "power cut must occur after the first journal block");
    drop(m);

    let reopened = ext4::Mount::open(disk).unwrap();
    assert_eq!(reopened.read_meta_byte_range(target * bs as u64, bs).unwrap(), before,
        "a partial body without a durable commit record is not replayable");
}

#[test]
fn partial_descriptor_and_data_body_without_commit_is_not_replayed() {
    let disk = CrashDisk::new(IMAGE, SECTOR);
    let dev: Arc<dyn BlockDevice> = disk.clone();
    let m = ext4::Mount::open(dev.clone()).unwrap();
    let bs = m.sb.block_size as usize;
    let jsb_sector = 32 * (bs as u64) / u64::from(SECTOR);
    let target = 107u64;
    let before = read_fs_block(&dev, target, bs);

    disk.arm(jsb_sector, CrashPoint::AfterFirstJournalDataBlock);
    let result = m.commit_metadata(alloc::vec![ext4::StagedBlock {
        target_lba: target,
        data: alloc::vec![0xF7; bs],
    }]);
    assert!(result.is_ok() || disk.crashed(),
        "partial descriptor/data interruption may surface as the interrupted transaction: {result:?}");
    assert!(disk.crashed(), "power cut must occur after descriptor plus first data block");
    drop(m);

    let reopened = ext4::Mount::open(disk).unwrap();
    assert_eq!(reopened.read_meta_byte_range(target * bs as u64, bs).unwrap(), before,
        "a partial descriptor/data body without a commit record is not replayable");
}

#[path = "journal_image/recovery.rs"]
mod recovery;

#[path = "journal_image/fast_commit.rs"]
mod fast_commit;

#[path = "journal_image/initialization.rs"]
mod initialization;
