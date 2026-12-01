use super::*;
use core::sync::atomic::{AtomicBool, Ordering};
use block::types::{BlockError, KResult};

struct RecoveryDisk {
    disk: Arc<CrashDisk>,
    failed_read: u64,
    fail_read: AtomicBool,
    fail_flush: AtomicBool,
}

impl BlockDevice for RecoveryDisk {
    fn block_size(&self) -> u32 { self.disk.block_size() }
    fn capacity_blocks(&self) -> u64 { self.disk.capacity_blocks() }
    fn submit_sync(&self, req: &mut BlockRequest) -> KResult<()> {
        if req.op == BlockOp::Read && req.start_block == self.failed_read
            && self.fail_read.swap(false, Ordering::AcqRel) { return Err(BlockError::Eio); }
        self.disk.submit_sync(req)
    }
    fn flush(&self) -> KResult<()> {
        if self.fail_flush.swap(false, Ordering::AcqRel) { return Err(BlockError::Eio); }
        self.disk.flush()
    }
}

#[test]
fn mount_retains_the_log_on_replay_read_and_home_flush_failure() {
    let disk = CrashDisk::new(IMAGE, SECTOR);
    let m = ext4::Mount::open(disk.clone()).unwrap();
    m.mark_state_dirty().unwrap();
    let bs = m.sb.block_size as usize;
    let ino = m.create_file(2, b"recover", 0o600, 0, 0).unwrap();
    m.write_at(ino, 0, &vec![0x1A; bs]).unwrap();
    let target_lba = m.extent_map(ino).unwrap()[0].1;
    let journal = m.extent_map(m.sb.journal_inum).unwrap();
    let journal_block = |logical: u32| {
        let &(start, phys, _, _) = journal.iter().find(|&&(start, _, len, _)|
            (start..start + len).contains(&logical)).unwrap();
        phys + u64::from(logical - start)
    };
    let journal_lba = journal_block(0);
    let sectors = bs as u64 / u64::from(SECTOR);
    disk.arm(journal_lba * sectors, CrashPoint::AfterPublish);
    let payload = vec![0x85; bs];
    m.commit_metadata(vec![ext4::StagedBlock { target_lba, data: payload.clone() }]).unwrap();
    assert!(disk.crashed());
    let crashed = CrashDisk::new(&disk.snapshot(), SECTOR);
    let raw: Arc<dyn BlockDevice> = crashed.clone();
    let jsb = || read_fs_block(&raw, journal_lba, bs);
    let dirty = jsb();
    let start = u32::from_be_bytes(dirty[28..32].try_into().unwrap());
    assert_ne!(start, 0);
    assert_eq!(read_fs_block(&raw, target_lba, bs), vec![0x1A; bs]);
    let fail = Arc::new(RecoveryDisk {
        disk: crashed, failed_read: journal_block(start + 3) * sectors,
        fail_read: AtomicBool::new(true), fail_flush: AtomicBool::new(false),
    });
    assert!(matches!(ext4::Mount::open(fail.clone()), Err(ext4::MountError::BlockIo)));
    assert!(!fail.fail_read.load(Ordering::Acquire), "read beyond last commit was issued");
    assert_eq!(jsb(), dirty);
    assert_eq!(read_fs_block(&raw, target_lba, bs), vec![0x1A; bs]);

    fail.fail_flush.store(true, Ordering::Release);
    assert!(matches!(ext4::Mount::open(fail.clone()), Err(ext4::MountError::BlockIo)));
    assert!(!fail.fail_flush.load(Ordering::Acquire));
    assert_eq!(jsb(), dirty, "a failed home barrier must leave the log replayable");

    let _mounted = ext4::Mount::open(fail).unwrap();
    assert_eq!(&jsb()[28..32], &[0; 4]);
    assert_eq!(read_fs_block(&raw, target_lba, bs), payload);
}
