//! Generic freeze holds writers while ext4 checkpoints and changes the on-disk recovery contract.
extern crate alloc;
mod common;

use std::sync::{Arc, atomic::{AtomicBool, Ordering}};
use block::{BlockDevice, BlockOp, BlockRequest};
use common::crash::CrashDisk;
use ext4::{rootfs::Ext4Mount, superblock::{EXT4_VALID_FS, INCOMPAT_RECOVER, Superblock}};
use vfs::VfsError;

const JOURNALED: &[u8] = include_bytes!("mini-j.img");
const DIRECT: &[u8] = include_bytes!("mini.img");

struct Disk {
    inner: Arc<CrashDisk>,
    fail_stamp: AtomicBool,
    fail_gdt_read: AtomicBool,
}

impl Disk {
    fn new(image: &[u8]) -> Arc<Self> {
        Arc::new(Self { inner: CrashDisk::new(image, 512), fail_stamp: AtomicBool::new(false), fail_gdt_read: AtomicBool::new(false) })
    }

    fn superblock(&self) -> Superblock {
        let mut req = BlockRequest::new_read(2, 2, 512);
        self.inner.submit_sync(&mut req).unwrap();
        let sb = Superblock::parse(&req.buffer).unwrap();
        assert!(ext4::csum::verify_superblock_csum(&sb, &req.buffer));
        sb
    }

    fn recover(&self) -> bool { self.superblock().feature_incompat & INCOMPAT_RECOVER != 0 }
}

impl BlockDevice for Disk {
    fn block_size(&self) -> u32 { self.inner.block_size() }
    fn capacity_blocks(&self) -> u64 { self.inner.capacity_blocks() }
    fn flush(&self) -> block::types::KResult<()> { self.inner.flush() }
    fn submit_sync(&self, req: &mut BlockRequest) -> block::types::KResult<()> {
        if req.op == BlockOp::Read && req.start_block == 4
            && self.fail_gdt_read.swap(false, Ordering::AcqRel) { return Err(block::types::BlockError::Eio); }
        if req.op == BlockOp::Write && req.start_block == 2
            && self.fail_stamp.swap(false, Ordering::AcqRel) { return Err(block::types::BlockError::Eio); }
        self.inner.submit_sync(req)
    }
}

#[test]
fn frozen_snapshot_mounts_independently_with_checkpointed_contents() {
    let disk = Disk::new(JOURNALED);
    let fs = Ext4Mount::open(disk.clone()).unwrap();
    let sb = common::realize_sb(fs.clone(), None, 1, "freeze".into());
    let m = &fs.state().mount;
    let ino = m.create_file(2, b"before", 0o600, 0, 0).unwrap();
    assert!(disk.recover());
    sb.freeze_super().unwrap();
    assert_eq!(sb.sb_freeze_level(), vfs::superblock::SB_FREEZE_COMPLETE);
    assert!(!sb.sb_start_write());
    assert!(!disk.recover());
    let frozen = disk.inner.snapshot();
    let copy = ext4::Mount::open(CrashDisk::new(&frozen, 512)).unwrap();
    assert_eq!(copy.lookup_path(b"/before").unwrap(), ino);
    ext4::commit_timer::tick(u64::MAX / 2);
    assert_eq!(disk.inner.snapshot(), frozen);
    sb.thaw_super().unwrap();
    assert!(disk.recover());
    assert!(sb.sb_start_write());
    sb.sb_end_write();
    sb.generic_shutdown_super();
    assert!(!disk.recover());
}

#[test]
fn rejected_freeze_and_thaw_markers_preserve_writer_admission_order() {
    let disk = Disk::new(JOURNALED);
    let fs = Ext4Mount::open(disk.clone()).unwrap();
    let sb = common::realize_sb(fs, None, 2, "freeze_error".into());
    disk.fail_stamp.store(true, Ordering::Release);
    assert_eq!(sb.freeze_super(), Err(VfsError::Eio));
    assert!(!disk.fail_stamp.load(Ordering::Acquire));
    assert!(disk.recover());
    assert!(!sb.is_frozen());
    sb.freeze_super().unwrap();
    disk.fail_stamp.store(true, Ordering::Release);
    assert_eq!(sb.thaw_super(), Err(VfsError::Eio));
    assert!(!disk.fail_stamp.load(Ordering::Acquire));
    assert!(!disk.recover());
    assert!(!sb.sb_start_write());
    sb.thaw_super().unwrap();
    assert!(disk.recover());
}

#[test]
fn unjournalled_freeze_preserves_mounted_state_until_final_shutdown() {
    let disk = Disk::new(DIRECT);
    let fs = Ext4Mount::open(disk.clone()).unwrap();
    let sb = common::realize_sb(fs, None, 3, "freeze-direct".into());
    sb.freeze_super().unwrap();
    for state in [disk.superblock(), { sb.thaw_super().unwrap(); disk.superblock() }] {
        assert_eq!(state.mount_state & EXT4_VALID_FS, 0);
        assert_eq!(state.feature_incompat & INCOMPAT_RECOVER, 0);
    }
    sb.generic_shutdown_super();
    assert_ne!(disk.superblock().mount_state & EXT4_VALID_FS, 0);
}

#[test]
fn failed_orphan_cleanup_skips_final_clean_stamp_and_recovery_retries() {
    let disk = Disk::new(JOURNALED);
    let fs = Ext4Mount::open(disk.clone()).unwrap();
    let sb = common::realize_sb(fs.clone(), None, 4, "shutdown".into());
    let st = fs.state();
    let free = st.mount.state_free_inodes();
    let orphan = st.mount.create_anonymous(2, 0o600).unwrap();
    st.mount.write_at(orphan, 0, &[1; 1024]).unwrap();
    st.orphan_insert(orphan);
    sb.sync_filesystem().unwrap();
    st.mount.fail_next_free_block_for_tests();
    sb.generic_shutdown_super();
    assert!(st.orphan_contains(orphan));
    assert!(disk.recover());
    assert_eq!(st.mount.read_sb_last_orphan().unwrap(), orphan);
    assert!(sb.s_wb_err.check(0));
    let recovered = ext4::Mount::open(CrashDisk::new(&disk.inner.snapshot(), 512)).unwrap();
    assert_eq!(recovered.read_sb_last_orphan().unwrap(), 0);
    assert_eq!(recovered.state_free_inodes(), free);
}


#[test]
fn final_reservation_cleanup_read_error_preserves_dirty_stamp() {
    let disk = Disk::new(JOURNALED);
    let fs = Ext4Mount::open(disk.clone()).unwrap();
    let sb = common::realize_sb(fs.clone(), None, 5, "shutdown-gdt".into());
    fs.state().mount.drop_metadata_cache_for_tests();
    disk.fail_gdt_read.store(true, Ordering::Release);
    sb.generic_shutdown_super();
    assert!(!disk.fail_gdt_read.load(Ordering::Acquire), "reservation teardown issued the GDT read");
    assert!(disk.recover());
    assert!(sb.s_wb_err.check(0));
    assert!(ext4::Mount::open(CrashDisk::new(&disk.inner.snapshot(), 512)).is_ok());
}

#[test]
fn uncommitted_journal_fails_freeze_and_final_shutdown_cannot_clear_recovery() {
    let disk = Disk::new(JOURNALED);
    let fs = Ext4Mount::open(disk.clone()).unwrap();
    let sb = common::realize_sb(fs.clone(), None, 6, "freeze-log".into());
    let m = &fs.state().mount;
    let journal = m.extent_map(m.sb.journal_inum).unwrap();
    let first = journal.iter().find(|(logical, _, _, _)| *logical == 0).unwrap().1;
    disk.inner.arm(first * u64::from(m.sb.block_size) / 512, common::crash::CrashPoint::ErrorAtCommit);
    m.create_file(2, b"uncommitted", 0o600, 0, 0).unwrap();
    assert_eq!(sb.freeze_super(), Err(VfsError::Eio));
    assert!(disk.inner.crashed());
    assert!(!sb.is_frozen());
    sb.generic_shutdown_super();
    assert!(disk.recover());
    let replay = ext4::Mount::open(CrashDisk::new(&disk.inner.snapshot(), 512)).unwrap();
    assert!(replay.lookup_path(b"/uncommitted").is_err());
}
