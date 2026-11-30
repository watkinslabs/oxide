//! Exercise read-only mount, recovery, remount and teardown through the VFS.
extern crate alloc;
mod common;

use block::{BlockDevice, BlockOp, BlockRequest};
use common::crash::CrashDisk;
use ext4::{rootfs::Ext4Mount, superblock::{Superblock, INCOMPAT_RECOVER}};
use std::sync::{Arc, atomic::{AtomicUsize, Ordering}};
use vfs::{VfsError, fs::{FsFlags, FsType}, superblock::SB_RDONLY};

struct Medium {
    disk: Arc<CrashDisk>,
    readonly: bool,
    writes: AtomicUsize,
}

impl BlockDevice for Medium {
    fn is_read_only(&self) -> bool { self.readonly }
    fn block_size(&self) -> u32 { self.disk.block_size() }
    fn capacity_blocks(&self) -> u64 { self.disk.capacity_blocks() }
    fn flush(&self) -> block::types::KResult<()> { self.disk.flush() }
    fn submit_sync(&self, req: &mut BlockRequest) -> block::types::KResult<()> {
        if !matches!(req.op, BlockOp::Read | BlockOp::Flush) {
            self.writes.fetch_add(1, Ordering::Relaxed);
            self.check_write_access(req.op)?;
        }
        self.disk.submit_sync(req)
    }
}

impl Medium {
    fn new(readonly: bool, incompat: u32, ro_compat: u32) -> Arc<Self> {
        let mut image = include_bytes!("mini-j.img").to_vec();
        let bytes = &mut image[1024..2048];
        for (offset, bits) in [(96, incompat), (100, ro_compat)] {
            let field = &mut bytes[offset..offset+4];
            let updated = u32::from_le_bytes((&*field).try_into().unwrap()) | bits;
            field.copy_from_slice(&updated.to_le_bytes());
        }
        let parsed = Superblock::parse(bytes).unwrap();
        ext4::csum::stamp_superblock_csum(&parsed, bytes);
        Arc::new(Self { disk: CrashDisk::new(&image, 512), readonly, writes: AtomicUsize::new(0) })
    }

    fn mount(self: &Arc<Self>, minor: u32, flags: u64, data: &str) -> vfs::KResult<Arc<vfs::SuperBlock>> {
        let ty = FsType::new("ext4", ext4::EXT4_SUPER_MAGIC.into(), FsFlags::FS_REQUIRES_DEV,
            Box::new(|_, _, _, _, _, _| unreachable!()));
        Ext4Mount::get_tree_bdev(ty, self.clone(), vfs::new_encode_dev(vfs::mkdev(244, minor)).into(),
            "/dev/test".into(), data, flags)
    }
}

#[test]
fn clean_and_physical_readonly_mount_sync_and_close_issue_no_writes() {
    for (minor, physical) in [(1, false), (2, true)] {
        let disk = Medium::new(physical, 0, 0);
        let before = disk.disk.snapshot();
        let sb = disk.mount(minor, SB_RDONLY, "").unwrap();
        sb.freeze_super().unwrap();
        sb.thaw_super().unwrap();
        sb.sync_filesystem().unwrap();
        ext4::commit_timer::tick(123456789);
        if physical {
            assert_eq!(sb.reconfigure_super(0, SB_RDONLY, ""), Err(VfsError::Erofs));
            assert!(sb.sb_rdonly());
        }
        assert!(sb.deactivate_super());
        assert_eq!(disk.writes.load(Ordering::Relaxed), 0);
        assert_eq!(before, disk.disk.snapshot());
    }
}

#[test]
fn unknown_ro_compat_admitted_readonly_and_rejected_on_writable_remount() {
    let disk = Medium::new(false, 0, 1 << 31);
    assert!(disk.mount(3, 0, "").is_err());
    let sb = disk.mount(3, SB_RDONLY, "").unwrap();
    assert_eq!(sb.reconfigure_super(0, SB_RDONLY, ""), Err(VfsError::Erofs));
    assert!(sb.sb_rdonly());
    assert!(sb.deactivate_super());
    assert_eq!(disk.writes.load(Ordering::Relaxed), 0);
}

#[test]
fn dirty_physical_readonly_requires_noload_and_preserves_recovery_flag() {
    let disk = Medium::new(true, INCOMPAT_RECOVER, 0);
    assert!(matches!(disk.mount(4, SB_RDONLY, ""), Err(VfsError::Erofs)));
    let bytes = disk.disk.snapshot();
    let sb = disk.mount(4, SB_RDONLY, "noload").unwrap();
    assert!(sb.deactivate_super());
    assert_eq!(disk.disk.snapshot(), bytes);
    assert_eq!(disk.writes.load(Ordering::Relaxed), 0);
}

#[test]
fn readonly_recovery_on_writable_media_clears_recover_without_mount_stamp() {
    let disk = Medium::new(false, INCOMPAT_RECOVER, 0);
    let before = disk.disk.snapshot();
    let sb = disk.mount(5, SB_RDONLY, "").unwrap();
    assert!(sb.deactivate_super());
    let after = disk.disk.snapshot();
    assert_ne!(disk.writes.load(Ordering::Relaxed), 0);
    assert_eq!(&before[1024 + 52..1024 + 54], &after[1024 + 52..1024 + 54]);
    assert_eq!(u32::from_le_bytes(after[1120..1124].try_into().unwrap()) & INCOMPAT_RECOVER, 0);
}
