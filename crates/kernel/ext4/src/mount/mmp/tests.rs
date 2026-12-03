use super::*;
use alloc::sync::Arc;
use block::{BlockDevice, BlockError, BlockOp, BlockRequest, MemDisk};
use core::sync::atomic::{AtomicBool, Ordering};

const IMAGE: &[u8] = include_bytes!("../../../tests/mini.img");
const MMP_BLOCK: u64 = 100;

struct FaultDisk {
    inner: Arc<MemDisk<sync::TaskList>>,
    fail_read: AtomicBool,
    fail_write: AtomicBool,
}

impl BlockDevice for FaultDisk {
    fn block_size(&self) -> u32 { self.inner.block_size() }
    fn capacity_blocks(&self) -> u64 { self.inner.capacity_blocks() }
    fn submit(&self, request: BlockRequest, completion: block::BlockCompletion) {
        let fail = match request.op {
            BlockOp::Read => self.fail_read.load(Ordering::Acquire),
            BlockOp::Write | BlockOp::WriteZeroes { .. } | BlockOp::Discard =>
                self.fail_write.load(Ordering::Acquire),
            BlockOp::Flush => false,
        };
        if fail { completion(request, Err(BlockError::Eio)); }
        else { self.inner.submit(request, completion); }
    }
    fn submit_sync(&self, request: &mut BlockRequest) -> block::KResult<()> {
        let fail = match request.op {
            BlockOp::Read => self.fail_read.load(Ordering::Acquire),
            BlockOp::Write | BlockOp::WriteZeroes { .. } | BlockOp::Discard =>
                self.fail_write.load(Ordering::Acquire),
            BlockOp::Flush => false,
        };
        if fail { Err(BlockError::Eio) } else { self.inner.submit_sync(request) }
    }
    fn flush(&self) -> block::KResult<()> {
        if self.fail_write.load(Ordering::Acquire) { Err(BlockError::Eio) }
        else { self.inner.flush() }
    }
}

fn mmp_image(seq: u32, corrupt: bool, block: u64) -> Vec<u8> {
    let mut image = IMAGE.to_vec();
    let sb_off = crate::superblock::SUPERBLOCK_OFFSET as usize;
    let sb_end = sb_off + crate::superblock::SUPERBLOCK_LEN;
    let incompat = read_u32(&image[sb_off..sb_end], crate::superblock::SB_OFF_FEATURE_INCOMPAT)
        | crate::superblock::INCOMPAT_MMP;
    image[sb_off + crate::superblock::SB_OFF_FEATURE_INCOMPAT
        ..sb_off + crate::superblock::SB_OFF_FEATURE_INCOMPAT + 4]
        .copy_from_slice(&incompat.to_le_bytes());
    image[sb_off + crate::superblock::SB_OFF_MMP_UPDATE_INTERVAL
        ..sb_off + crate::superblock::SB_OFF_MMP_UPDATE_INTERVAL + 2]
        .copy_from_slice(&5u16.to_le_bytes());
    image[sb_off + crate::superblock::SB_OFF_MMP_BLOCK
        ..sb_off + crate::superblock::SB_OFF_MMP_BLOCK + 8]
        .copy_from_slice(&block.to_le_bytes());
    let parsed = crate::Superblock::parse(&image[sb_off..sb_end]).unwrap();
    crate::csum::stamp_superblock_csum(&parsed, &mut image[sb_off..sb_end]);
    if block < parsed.blocks_count() {
        let off = block as usize * parsed.block_size as usize;
        image[off..off + RECORD_LEN].fill(0);
        image[off..off + 4].copy_from_slice(&MAGIC.to_le_bytes());
        image[off + SEQ_OFF..off + SEQ_OFF + 4].copy_from_slice(&seq.to_le_bytes());
        image[off + CHECK_INTERVAL_OFF..off + CHECK_INTERVAL_OFF + 2]
            .copy_from_slice(&5u16.to_le_bytes());
        let sum = checksum(parsed.metadata_csum_seed(), &image[off..off + RECORD_LEN]);
        image[off + CHECKSUM_OFF..off + CHECKSUM_OFF + 4]
            .copy_from_slice(&(sum ^ u32::from(corrupt)).to_le_bytes());
    }
    image
}

fn disk(image: Vec<u8>) -> Arc<MemDisk<sync::TaskList>> {
    let disk = MemDisk::new(512, image.len() as u64 / 512);
    disk.submit_sync(&mut BlockRequest::new_write(0, (image.len() / 512) as u32, image)).unwrap();
    disk
}

fn fault_disk(image: Vec<u8>) -> Arc<FaultDisk> {
    Arc::new(FaultDisk { inner: disk(image), fail_read: AtomicBool::new(false),
        fail_write: AtomicBool::new(false) })
}

fn read_record(disk: &dyn BlockDevice) -> Vec<u8> {
    let mut request = BlockRequest::new_read(MMP_BLOCK * 2, 2, 512);
    disk.submit_sync(&mut request).unwrap();
    request.buffer
}

fn sb(metadata: bool) -> crate::Superblock {
    let mut raw = [0u8; crate::superblock::SUPERBLOCK_LEN];
    raw[0x04..0x08].copy_from_slice(&128u32.to_le_bytes());
    raw[0x18..0x1c].copy_from_slice(&0u32.to_le_bytes());
    raw[0x1c..0x20].copy_from_slice(&0u32.to_le_bytes());
    raw[0x20..0x24].copy_from_slice(&128u32.to_le_bytes());
    raw[0x24..0x28].copy_from_slice(&128u32.to_le_bytes());
    raw[0x28..0x2c].copy_from_slice(&32u32.to_le_bytes());
    raw[0x38..0x3a].copy_from_slice(&crate::EXT4_SUPER_MAGIC.to_le_bytes());
    raw[0x58..0x5a].copy_from_slice(&128u16.to_le_bytes());
    raw[0x60..0x64].copy_from_slice(&crate::superblock::INCOMPAT_CSUM_SEED.to_le_bytes());
    if metadata { raw[0x64..0x68].copy_from_slice(&crate::superblock::RO_COMPAT_METADATA_CSUM.to_le_bytes()); }
    raw[crate::superblock::SB_OFF_CHECKSUM_SEED..crate::superblock::SB_OFF_CHECKSUM_SEED + 4]
        .copy_from_slice(&0x1234_5678u32.to_le_bytes());
    crate::Superblock::parse(&raw).unwrap()
}

fn cfg(sb: &crate::Superblock) -> MmpConfig {
    MmpConfig { enabled: true, block: MMP_BLOCK, first_data_block: 0,
        blocks_count: sb.blocks_count(), block_size: sb.block_size, update_secs: 5,
        metadata_csum: sb.has_metadata_csum(), csum_seed: sb.metadata_csum_seed() }
}

#[test]
fn checksum_covers_exact_record_prefix() {
    let sb = sb(true);
    let mut record = [0u8; RECORD_LEN];
    record[..4].copy_from_slice(&MAGIC.to_le_bytes());
    stamp(cfg(&sb), &mut record);
    assert_eq!(verify(cfg(&sb), &record), Ok(()));
    record[500] ^= 1;
    assert_eq!(verify(cfg(&sb), &record), Err(MountError::MmpBadChecksum));
}

#[test]
fn checksum_is_not_required_without_metadata_csum() {
    let sb = sb(false);
    let mut record = [0u8; RECORD_LEN];
    record[..4].copy_from_slice(&MAGIC.to_le_bytes());
    record[CHECKSUM_OFF..].copy_from_slice(&0xdead_beefu32.to_le_bytes());
    assert_eq!(verify(cfg(&sb), &record), Ok(()));
}

#[test]
fn malformed_magic_is_corruption() {
    let sb = sb(false);
    assert_eq!(verify(cfg(&sb), &[0u8; RECORD_LEN]), Err(MountError::MmpBadMagic));
}

#[test]
fn clean_record_is_claimed_and_clean_stop_releases_it() {
    let disk = disk(mmp_image(SEQ_CLEAN, false, MMP_BLOCK));
    let mount = Mount::open(disk.clone()).unwrap();
    assert!(mount.system_zones.contains(&(MMP_BLOCK, MMP_BLOCK + 1)));
    let claimed = read_u32(&read_record(&*disk), SEQ_OFF);
    assert!(claimed <= SEQ_MAX);
    mount.stop_mmp(true).unwrap();
    assert_eq!(read_u32(&read_record(&*disk), SEQ_OFF), SEQ_CLEAN);
}

#[test]
fn checker_bad_checksum_and_bad_block_are_refused() {
    for (image, error) in [
        (mmp_image(SEQ_FSCK, false, MMP_BLOCK), MountError::MultipleMount),
        (mmp_image(SEQ_CLEAN, true, MMP_BLOCK), MountError::MmpBadChecksum),
        (mmp_image(SEQ_CLEAN, false, 2048), MountError::MmpInvalidBlock),
    ] {
        match Mount::open(disk(image)) {
            Err(actual) => assert_eq!(actual, error),
            Ok(_) => panic!("MMP admission unexpectedly succeeded"),
        }
    }
}

#[test]
fn active_sequence_wait_is_bounded_by_the_record_interval() {
    assert_eq!(admission_wait(7, 5), Ok(11));
    assert_eq!(admission_wait(7, 300), Ok(360));
    assert_eq!(admission_wait(SEQ_MAX + 2, 5), Ok(11));
    assert_eq!(admission_wait(SEQ_CLEAN, 300), Ok(0));
    assert_eq!(wait_outcome(sched::WaitOutcome::Interrupted), Err(MountError::MountInterrupted));
    assert_eq!(wait_outcome(sched::WaitOutcome::TimedOut), Ok(()));
}

#[test]
fn updater_detects_takeover_and_never_marks_the_foreign_claim_clean() {
    let disk = disk(mmp_image(SEQ_CLEAN, false, MMP_BLOCK));
    let mount = Mount::open(disk.clone()).unwrap();
    mount.update_mmp(1);
    let mut foreign = read_record(&*disk);
    let foreign_seq: u32 = if read_u32(&foreign, SEQ_OFF) == 42 { 43 } else { 42 };
    foreign[SEQ_OFF..SEQ_OFF + 4].copy_from_slice(&foreign_seq.to_le_bytes());
    stamp(cfg(&mount.sb), &mut foreign);
    disk.submit_sync(&mut BlockRequest::new_write(MMP_BLOCK * 2, 2, foreign)).unwrap();

    mount.update_mmp(12 * NS_PER_SEC);
    assert!(mount.journal_aborted.load(core::sync::atomic::Ordering::Acquire));
    mount.stop_mmp(true).unwrap();
    assert_eq!(read_u32(&read_record(&*disk), SEQ_OFF), foreign_seq);
}

#[test]
fn failed_heartbeat_does_not_advance_the_published_claim() {
    let disk = fault_disk(mmp_image(SEQ_CLEAN, false, MMP_BLOCK));
    let mount = Mount::open(disk.clone()).unwrap();
    let published = read_u32(&read_record(&*disk), SEQ_OFF);
    disk.fail_write.store(true, Ordering::Release);
    mount.update_mmp(1);
    assert_eq!(read_u32(&read_record(&*disk), SEQ_OFF), published);

    disk.fail_write.store(false, Ordering::Release);
    let mut foreign = read_record(&*disk);
    let foreign_seq = published.saturating_add(7);
    foreign[SEQ_OFF..SEQ_OFF + 4].copy_from_slice(&foreign_seq.to_le_bytes());
    stamp(cfg(&mount.sb), &mut foreign);
    disk.submit_sync(&mut BlockRequest::new_write(MMP_BLOCK * 2, 2, foreign)).unwrap();
    mount.update_mmp(6 * NS_PER_SEC);
    assert_eq!(read_u32(&read_record(&*disk), SEQ_OFF), foreign_seq);
    assert!(mount.journal_aborted.load(Ordering::Acquire));
    assert_eq!(mount.mmp_status(), Err(MountError::MultipleMount));
    mount.stop_mmp(false).unwrap();
}

#[test]
fn clean_release_revalidates_before_touching_the_record() {
    let disk = disk(mmp_image(SEQ_CLEAN, false, MMP_BLOCK));
    let mount = Mount::open(disk.clone()).unwrap();
    let mut foreign = read_record(&*disk);
    let foreign_seq = read_u32(&foreign, SEQ_OFF).saturating_add(9);
    foreign[SEQ_OFF..SEQ_OFF + 4].copy_from_slice(&foreign_seq.to_le_bytes());
    stamp(cfg(&mount.sb), &mut foreign);
    disk.submit_sync(&mut BlockRequest::new_write(MMP_BLOCK * 2, 2, foreign)).unwrap();
    assert_eq!(mount.stop_mmp(true), Err(MountError::MultipleMount));
    assert_eq!(read_u32(&read_record(&*disk), SEQ_OFF), foreign_seq);
}

#[test]
fn late_mount_failure_stops_the_same_claim_owner() {
    let disk = disk(mmp_image(SEQ_CLEAN, false, MMP_BLOCK));
    let mount = Arc::new(Mount::open(disk.clone()).unwrap());
    let state = crate::rootfs::RootfsState::new(mount.clone());
    crate::commit_timer::register(&mount);
    assert_eq!(state.set_sb(alloc::sync::Weak::new()), Err(vfs::VfsError::Enodev));
    assert_eq!(read_u32(&read_record(&*disk), SEQ_OFF), SEQ_CLEAN);
    assert!(mount.writeback_state() == crate::mount::WritebackState::Closed);
}

#[test]
fn mmp_validation_errors_keep_their_linux_errnos() {
    assert_eq!(crate::mount::errors::vfs_errno(MountError::MmpBadMagic), vfs::VfsError::Euclean);
    assert_eq!(crate::mount::errors::vfs_errno(MountError::MmpBadChecksum), vfs::VfsError::Ebadmsg);
    assert_eq!(crate::mount::errors::vfs_errno(MountError::MmpInvalidBlock), vfs::VfsError::Einval);
}

#[test]
fn direct_mmp_io_errors_reach_the_lifecycle_owner() {
    let disk = fault_disk(mmp_image(SEQ_CLEAN, false, MMP_BLOCK));
    let mount = Mount::open(disk.clone()).unwrap();
    disk.fail_read.store(true, Ordering::Release);
    assert_eq!(mount.read_mmp_block(), Err(MountError::BlockIo));
    disk.fail_read.store(false, Ordering::Release);
    disk.fail_write.store(true, Ordering::Release);
    assert_eq!(mount.stop_mmp(true), Err(MountError::BlockIo));
}

#[test]
fn runtime_mmp_read_failure_reaches_the_warning_consumer() {
    let disk = fault_disk(mmp_image(SEQ_CLEAN, false, MMP_BLOCK));
    let mount = Arc::new(Mount::open(disk.clone()).unwrap());
    let _state = crate::rootfs::RootfsState::new(Arc::clone(&mount));
    disk.fail_read.store(true, Ordering::Release);
    mount.update_mmp(1);
    assert_eq!(mount.warning_count(), 1);
}

#[test]
fn per_superblock_owner_drives_mmp_without_a_registry() {
    let disk = disk(mmp_image(SEQ_CLEAN, false, MMP_BLOCK));
    let mount = Mount::open(disk.clone()).unwrap();
    let before = read_u32(&read_record(&*disk), SEQ_OFF);
    mount.update_mmp(1);
    assert_ne!(read_u32(&read_record(&*disk), SEQ_OFF), before);
    mount.stop_mmp(true).unwrap();
}
