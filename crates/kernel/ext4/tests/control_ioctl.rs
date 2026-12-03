//! Forced-shutdown, extent-state and journal-checkpoint ioctl backend coverage.

extern crate alloc;
mod common;

use alloc::string::String;
use alloc::sync::Arc;
use common::crash::CrashDisk;
use std::{fs, io::Write, process::Command};

use block::{BlockDevice, BlockOp, BlockRequest, MemDisk};
use sync::TaskList;
use vfs::fs::FileSystem;
use vfs::{Dentry, File, FileIoctlCmd, FileIoctlReply, OpenFlags, SuperBlock, VfsError};

const IMAGE: &[u8] = include_bytes!("mini-j.img");
const NO_JOURNAL: &[u8] = include_bytes!("mini.img");
const SECTOR: u32 = 512;

struct NoDiscard(Arc<dyn BlockDevice>);

impl BlockDevice for NoDiscard {
    fn block_size(&self) -> u32 { self.0.block_size() }
    fn capacity_blocks(&self) -> u64 { self.0.capacity_blocks() }
    fn submit_sync(&self, request: &mut BlockRequest) -> block::KResult<()> {
        if matches!(request.op, BlockOp::WriteZeroes { .. }) {
            Err(block::BlockError::Eopnotsupp)
        } else { self.0.submit_sync(request) }
    }
    fn flush(&self) -> block::KResult<()> { self.0.flush() }
}

fn disk_from(bytes: &[u8]) -> Arc<dyn BlockDevice> {
    let image = bytes.to_vec();
    let cap = image.len() as u64 / u64::from(SECTOR);
    let disk: Arc<MemDisk<TaskList>> = MemDisk::new(SECTOR, cap);
    let mut request = BlockRequest {
        op: BlockOp::Write, start_block: 0, len_blocks: cap as u32,
        buffer: image, ..Default::default()
    };
    disk.submit_sync(&mut request).expect("seed image");
    disk
}

fn disk() -> Arc<dyn BlockDevice> { disk_from(IMAGE) }

fn mount_on(disk: Arc<dyn BlockDevice>) -> (Arc<ext4::rootfs::Ext4Mount>, Arc<SuperBlock>) {
    common::boot_hosted_pmm();
    let m = ext4::rootfs::Ext4Mount::open(disk).expect("mount");
    let fs: Arc<dyn FileSystem> = m.clone();
    let root = fs.root();
    let sb = common::realize_sb(fs, root, 0xE471_F1A8, String::from("ext4"));
    (m, sb)
}

fn mount() -> (Arc<ext4::rootfs::Ext4Mount>, Arc<SuperBlock>) { mount_on(disk()) }

fn open(inode: vfs::InodeHold) -> vfs::FileRef {
    let dentry = Dentry::new_root(Arc::clone(&inode));
    File::new(Arc::clone(&inode), dentry, OpenFlags::O_RDWR)
}

fn state(file: &vfs::File) -> u32 {
    match file.unlocked_ioctl(&vfs::IDENTITY, &vfs::Cred::root(), FileIoctlCmd::Ext4GetState)
        .expect("get state") {
        FileIoctlReply::U32(state) => state,
        other => panic!("unexpected state reply: {other:?}"),
    }
}

#[test]
fn precache_and_clear_share_the_canonical_metadata_cache_and_state() {
    let (m, _sb) = mount();
    let inode = m.state().create_at(b"/precache", 0o644).expect("create");
    let bs = u64::from(m.state().mount.sb.block_size);
    for logical in (0..12u64).step_by(2) {
        assert_eq!(inode.write(logical * bs, &[logical as u8 + 1]), Ok(1));
    }
    inode.i_mapping().expect("mapping").writeback().expect("writeback");
    let file = open(inode);
    assert_eq!(state(&file), 0);
    file.unlocked_ioctl(&vfs::IDENTITY, &vfs::Cred::root(),
        FileIoctlCmd::Ext4PrecacheExtents).expect("precache");
    assert_eq!(state(&file), 1);
    let mut other = vfs::Cred::root();
    other.uid = 1000;
    other.cap_fowner = false;
    assert_eq!(file.unlocked_ioctl(&vfs::IDENTITY, &other,
        FileIoctlCmd::Ext4ClearEsCache), Err(VfsError::Eacces));
    assert_eq!(state(&file), 1);
    file.unlocked_ioctl(&vfs::IDENTITY, &vfs::Cred::root(),
        FileIoctlCmd::Ext4ClearEsCache).expect("clear");
    assert_eq!(state(&file), 0);
}

#[test]
fn checkpoint_validates_capability_flags_and_flushes_the_live_journal() {
    let (m, _sb) = mount();
    let inode = m.state().create_at(b"/checkpoint", 0o644).expect("create");
    let file = open(inode);
    assert_eq!(file.unlocked_ioctl(&vfs::IDENTITY, &vfs::Cred::root(),
        FileIoctlCmd::Ext4Checkpoint { flags: 0, cap_sys_admin: false }),
        Err(VfsError::Eperm));
    assert_eq!(file.unlocked_ioctl(&vfs::IDENTITY, &vfs::Cred::root(),
        FileIoctlCmd::Ext4Checkpoint { flags: 8, cap_sys_admin: true }),
        Err(VfsError::Einval));
    assert_eq!(file.unlocked_ioctl(&vfs::IDENTITY, &vfs::Cred::root(),
        FileIoctlCmd::Ext4Checkpoint { flags: 3, cap_sys_admin: true }),
        Err(VfsError::Einval));
    file.unlocked_ioctl(&vfs::IDENTITY, &vfs::Cred::root(),
        FileIoctlCmd::Ext4Checkpoint { flags: 4, cap_sys_admin: true })
        .expect("dry-run");
    file.unlocked_ioctl(&vfs::IDENTITY, &vfs::Cred::root(),
        FileIoctlCmd::Ext4Checkpoint { flags: 0, cap_sys_admin: true })
        .expect("checkpoint");
    file.unlocked_ioctl(&vfs::IDENTITY, &vfs::Cred::root(),
        FileIoctlCmd::Ext4Checkpoint { flags: 1, cap_sys_admin: true })
        .expect("checkpoint and discard log");
    m.state().mount.create_file(2, b"after-discard", 0o644, 0, 0)
        .expect("journal after discard");
    file.unlocked_ioctl(&vfs::IDENTITY, &vfs::Cred::root(),
        FileIoctlCmd::Ext4Checkpoint { flags: 2, cap_sys_admin: true })
        .expect("checkpoint and zero log");
}

#[test]
fn checkpoint_requires_a_mounted_journal() {
    let (m, _sb) = mount_on(disk_from(NO_JOURNAL));
    let root = m.state().lookup_inode_any(b"/").expect("root");
    let file = open(root);
    assert_eq!(file.unlocked_ioctl(&vfs::IDENTITY, &vfs::Cred::root(),
        FileIoctlCmd::Ext4Checkpoint { flags: 0, cap_sys_admin: true }),
        Err(VfsError::Enodev));
}

#[test]
fn checkpoint_checks_discard_support_before_dry_run() {
    let (m, _sb) = mount_on(Arc::new(NoDiscard(disk())));
    let root = m.state().lookup_inode_any(b"/").expect("root");
    let file = open(root);
    assert_eq!(file.unlocked_ioctl(&vfs::IDENTITY, &vfs::Cred::root(),
        FileIoctlCmd::Ext4Checkpoint { flags: 1 | 4, cap_sys_admin: true }),
        Err(VfsError::Eopnotsupp));
}

#[test]
fn checkpoint_zeroout_falls_back_to_explicit_journal_writes() {
    let (m, _sb) = mount_on(Arc::new(NoDiscard(disk())));
    let root = m.state().lookup_inode_any(b"/").expect("root");
    let file = open(root);
    file.unlocked_ioctl(&vfs::IDENTITY, &vfs::Cred::root(),
        FileIoctlCmd::Ext4Checkpoint { flags: 2, cap_sys_admin: true })
        .expect("zeroout fallback");
    m.state().mount.create_file(2, b"after-zeroout", 0o644, 0, 0)
        .expect("journal after zeroout fallback");
}

#[test]
fn forced_shutdown_is_idempotent_and_refuses_later_mutation() {
    let (m, _sb) = mount();
    let inode = m.state().create_at(b"/shutdown", 0o644).expect("create");
    let file = open(inode);
    assert_eq!(file.unlocked_ioctl(&vfs::IDENTITY, &vfs::Cred::root(),
        FileIoctlCmd::Ext4Shutdown { mode: 2, cap_sys_admin: false }),
        Err(VfsError::Eperm));
    assert_eq!(file.unlocked_ioctl(&vfs::IDENTITY, &vfs::Cred::root(),
        FileIoctlCmd::Ext4Shutdown { mode: 3, cap_sys_admin: true }),
        Err(VfsError::Einval));
    file.unlocked_ioctl(&vfs::IDENTITY, &vfs::Cred::root(),
        FileIoctlCmd::Ext4Shutdown { mode: 2, cap_sys_admin: true })
        .expect("shutdown");
    file.unlocked_ioctl(&vfs::IDENTITY, &vfs::Cred::root(),
        FileIoctlCmd::Ext4Shutdown { mode: 0, cap_sys_admin: true })
        .expect("idempotent shutdown");
    let mut byte = [0];
    assert_eq!(file.inode().read(0, &mut byte), Err(VfsError::Eio));
    assert_eq!(m.state().mount.create_file(2, b"after-shutdown", 0o644, 0, 0),
        Err(ext4::MountError::ForcedShutdown));
}

#[test]
fn default_and_logflush_shutdown_modes_quiesce_before_refusing_io() {
    for mode in [0, 1] {
        let (m, _sb) = mount();
        let inode = m.state().create_at(b"/shutdown-mode", 0o644).expect("create");
        assert_eq!(inode.write(0, b"dirty"), Ok(5));
        let file = open(inode);
        file.unlocked_ioctl(&vfs::IDENTITY, &vfs::Cred::root(),
            FileIoctlCmd::Ext4Shutdown { mode, cap_sys_admin: true })
            .expect("shutdown mode");
        let mut byte = [0];
        assert_eq!(file.inode().read(0, &mut byte), Err(VfsError::Eio));
    }
}

#[test]
fn default_shutdown_leaves_an_offline_consistent_image() {
    let disk = CrashDisk::new(IMAGE, SECTOR);
    let (m, _sb) = mount_on(disk.clone());
    let inode = m.state().create_at(b"/shutdown-check", 0o644).expect("create");
    assert_eq!(inode.write(0, b"durable"), Ok(7));
    let file = open(inode);
    file.unlocked_ioctl(&vfs::IDENTITY, &vfs::Cred::root(),
        FileIoctlCmd::Ext4Shutdown { mode: 0, cap_sys_admin: true })
        .expect("default shutdown");
    let path = std::env::temp_dir().join(format!("oxide-shutdown-{}.img", std::process::id()));
    fs::File::create_new(&path).expect("create checker image")
        .write_all(&disk.snapshot()).expect("write checker image");
    let check = Command::new("e2fsck").arg("-fn").arg(&path).output().expect("run e2fsck");
    fs::remove_file(path).expect("remove checker image");
    assert!(check.status.success(), "{}", String::from_utf8_lossy(&check.stdout));
}
