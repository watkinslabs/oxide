//! The ext3 mount type uses the same ext4 driver and the legacy block map.
extern crate alloc;
mod common;

use common::crash::CrashDisk;
use ext4::rootfs::Ext4Mount;
use std::{fs, process::Command, sync::Arc};
use vfs::fs::FileSystem;

#[test]
fn legacy_mount_preserves_inode_format_and_passes_fsck_after_shutdown() {
    let path = std::env::temp_dir().join(format!("oxide-legacy-create-{}.img", std::process::id()));
    fs::File::create_new(&path).unwrap().set_len(32 << 20).unwrap();
    assert!(Command::new("mkfs.ext3").args(["-q", "-F", "-I", "256"])
        .arg(&path).status().unwrap().success());
    let disk = CrashDisk::new(&fs::read(&path).unwrap(), 512);
    let fs = Ext4Mount::open_with_type(disk.clone(), None, "", Some(false)).unwrap();
    let vfs: Arc<dyn FileSystem> = fs.clone();
    let sb = common::realize_sb(vfs, fs.root(), 13, String::from("ext3"));
    let m = &fs.state().mount;
    let dir = m.create_dir(2, b"subdir", 0o755, 0, 0).unwrap();
    let file = m.create_file(dir, b"file", 0o644, 0, 0).unwrap();
    let link = m.create_symlink(dir, b"link", &[b'z'; 100], 0, 0).unwrap();
    for ino in [dir, file, link] {
        assert_eq!(m.read_inode(ino).unwrap().i_flags & ext4::inode::EXT4_EXTENTS_FL, 0);
    }
    assert!(m.read_inode(file).unwrap().i_block.iter().all(|b| *b == 0));
    m.write_at(file, 0, b"file contents").unwrap();
    assert!(sb.deactivate_super());
    fs::write(&path, disk.snapshot()).unwrap();
    let check = Command::new("e2fsck").arg("-fn").arg(&path).output().unwrap();
    fs::remove_file(path).unwrap();
    assert!(check.status.success(), "{}", String::from_utf8_lossy(&check.stdout));
}

#[test]
fn ext3_type_rejects_an_extent_filesystem_before_it_writes() {
    let disk = CrashDisk::new(include_bytes!("mini-j.img"), 512);
    let initial = disk.snapshot();
    assert!(Ext4Mount::open_with_type(disk.clone(), None, "", Some(true)).is_err());
    assert_eq!(initial, disk.snapshot());
}
