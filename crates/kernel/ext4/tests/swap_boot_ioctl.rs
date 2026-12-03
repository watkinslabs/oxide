//! `EXT4_IOC_SWAP_BOOT` backend coverage over a real ext4 image.

extern crate alloc;
mod common;

use alloc::string::String;
use alloc::sync::Arc;
use common::crash::CrashDisk;
use std::{fs, io::Write, process::Command};

use block::{BlockDevice, BlockOp, BlockRequest, MemDisk};
use sync::TaskList;
use vfs::fs::FileSystem;
use vfs::{Dentry, File, FileIoctlCmd, OpenFlags, SuperBlock, VfsError};

const IMAGE: &[u8] = include_bytes!("mini-j.img");
const SECTOR: u32 = 512;

fn shared_disk() -> Arc<dyn BlockDevice> {
    let image = IMAGE.to_vec();
    let cap = image.len() as u64 / u64::from(SECTOR);
    let disk: Arc<MemDisk<TaskList>> = MemDisk::new(SECTOR, cap);
    let mut req = BlockRequest {
        op: BlockOp::Write, start_block: 0, len_blocks: cap as u32,
        buffer: image, ..Default::default()
    };
    disk.submit_sync(&mut req).expect("seed memdisk");
    disk
}

fn mount(disk: Arc<dyn BlockDevice>) -> (Arc<ext4::rootfs::Ext4Mount>, Arc<SuperBlock>) {
    common::boot_hosted_pmm();
    let m = ext4::rootfs::Ext4Mount::open(disk).expect("Ext4Mount::open");
    let fs: Arc<dyn FileSystem> = m.clone();
    let root = fs.root();
    let sb = common::realize_sb(fs, root, 0xE471_F1A8, String::from("ext4"));
    (m, sb)
}

fn open_file(inode: vfs::InodeHold) -> vfs::FileRef {
    let dentry = Dentry::new_root(Arc::clone(&inode));
    File::new(Arc::clone(&inode), dentry, OpenFlags::O_RDWR)
}

#[test]
fn exchanges_data_with_reserved_inode_and_round_trips_after_remount() {
    let disk = CrashDisk::new(IMAGE, SECTOR);
    let (m, sb) = mount(disk.clone());
    let inode = m.state().create_at(b"/boot-payload", 0o644).expect("create payload");
    let ino = m.state().mount.lookup_path(b"/boot-payload").expect("lookup payload");
    let payload = b"oxide boot payload";
    assert_eq!(inode.write(0, payload), Ok(payload.len()));
    inode.i_mapping().expect("mapping").writeback().expect("writeback");
    let file = open_file(inode);
    assert_eq!(file.unlocked_ioctl(&vfs::IDENTITY, &vfs::Cred::root(),
        FileIoctlCmd::SwapExt4Boot(false)), Err(VfsError::Eperm));
    file.unlocked_ioctl(&vfs::IDENTITY, &vfs::Cred::root(),
        FileIoctlCmd::SwapExt4Boot(true)).expect("install boot payload");
    assert_eq!(file.inode().size(), 0);

    drop(file); drop(m);
    assert!(sb.deactivate_super(), "persist boot swap");
    let path = std::env::temp_dir().join(format!("oxide-swap-boot-{}.img", std::process::id()));
    fs::File::create_new(&path).expect("create checker image")
        .write_all(&disk.snapshot()).expect("write checker image");
    let check = Command::new("e2fsck").arg("-fn").arg(&path).output().expect("run e2fsck");
    fs::remove_file(path).expect("remove checker image");
    assert!(check.status.success(), "{}", String::from_utf8_lossy(&check.stdout));
    let (m2, _sb2) = mount(disk);
    let boot = m2.state().wrap_file(5).expect("reserved boot inode");
    let mut got = [0u8; 18];
    assert_eq!(boot.read(0, &mut got), Ok(payload.len()));
    assert_eq!(&got[..payload.len()], payload);
    let caller = m2.state().wrap_file(ino).expect("caller after remount");
    assert_eq!(caller.size(), 0);
    let file = open_file(caller);
    file.unlocked_ioctl(&vfs::IDENTITY, &vfs::Cred::root(),
        FileIoctlCmd::SwapExt4Boot(true)).expect("restore caller payload");
    let mut restored = [0u8; 18];
    assert_eq!(file.inode().read(0, &mut restored), Ok(payload.len()));
    assert_eq!(&restored[..payload.len()], payload);
    assert_eq!(m2.state().mount.read_inode(5).expect("empty boot inode").size, 0);
}

#[test]
fn second_inode_failure_publishes_neither_inode() {
    let disk = shared_disk();
    let (m, _sb) = mount(disk);
    let inode = m.state().create_at(b"/boot-failure", 0o644).expect("create payload");
    let ino = m.state().mount.lookup_path(b"/boot-failure").expect("lookup payload");
    assert_eq!(inode.write(0, b"failure payload"), Ok(15));
    inode.i_mapping().expect("mapping").writeback().expect("writeback");
    let caller_before = m.state().mount.read_inode_bytes(ino).expect("caller before").0;
    let boot_before = m.state().mount.read_inode_bytes(5).expect("boot before").0;
    m.state().mount.fail_inode_write_for_tests(5, 0);
    let file = open_file(inode);
    assert_eq!(file.unlocked_ioctl(&vfs::IDENTITY, &vfs::Cred::root(),
        FileIoctlCmd::SwapExt4Boot(true)), Err(VfsError::Eio));
    assert_eq!(m.state().mount.read_inode_bytes(ino).expect("caller after").0, caller_before);
    assert_eq!(m.state().mount.read_inode_bytes(5).expect("boot after").0, boot_before);
    let mut got = [0u8; 15];
    assert_eq!(file.inode().read(0, &mut got), Ok(15));
    assert_eq!(&got, b"failure payload");
}

#[test]
fn preserves_an_external_extent_tree() {
    let disk = shared_disk();
    let (m, _sb) = mount(disk);
    let inode = m.state().create_at(b"/boot-tree", 0o644).expect("create payload");
    let ino = m.state().mount.lookup_path(b"/boot-tree").expect("lookup payload");
    let bs = u64::from(m.state().mount.sb.block_size);
    for logical in (0..12u64).step_by(2) {
        assert_eq!(inode.write(logical * bs, &[logical as u8 + 1]), Ok(1));
    }
    inode.i_mapping().expect("mapping").writeback().expect("writeback");
    assert!(m.state().mount.extent_map(ino).expect("caller extents").len() > 4);
    let file = open_file(inode);
    file.unlocked_ioctl(&vfs::IDENTITY, &vfs::Cred::root(),
        FileIoctlCmd::SwapExt4Boot(true)).expect("swap external tree");
    assert!(m.state().mount.extent_map(5).expect("boot external extents").len() > 4);
    let boot = m.state().wrap_file(5).expect("boot inode");
    for logical in (0..12u64).step_by(2) {
        let mut byte = [0];
        assert_eq!(boot.read(logical * bs, &mut byte), Ok(1));
        assert_eq!(byte[0], logical as u8 + 1);
    }
}
