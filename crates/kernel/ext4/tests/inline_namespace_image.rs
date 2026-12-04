//! Inline-directory namespace mutations retain one inode and directory owner.

extern crate alloc;
mod common;

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use block::{BlockDevice, BlockOp, BlockRequest, MemDisk};
use sync::TaskList;
use vfs::fs::FileSystem;
use vfs::SuperBlock;

const SECTOR: u32 = 512;
const INLINE: u32 = ext4::inode::EXT4_INLINE_DATA_FL;

fn image() -> Vec<u8> {
    let path = std::env::temp_dir().join(std::format!(
        "oxide-ext4-inline-namespace-{}-{:?}.img", std::process::id(), std::thread::current().id()));
    let _ = std::fs::remove_file(&path);
    let status = std::process::Command::new("truncate")
        .args(["-s", "32M", path.to_str().unwrap()]).status().expect("run truncate");
    assert!(status.success(), "truncate inline image");
    let status = std::process::Command::new("mkfs.ext4")
        .args(["-q", "-F", "-O", "inline_data,^64bit", path.to_str().unwrap()])
        .status().expect("run mkfs.ext4");
    assert!(status.success(), "format inline image");
    for dir in ["/inline", "/a", "/b"] {
        let status = std::process::Command::new("debugfs")
            .args(["-w", "-R", &std::format!("mkdir {dir}"), path.to_str().unwrap()])
            .status().expect("run debugfs");
        assert!(status.success(), "create inline directory {dir}");
    }
    let bytes = std::fs::read(&path).expect("read inline image");
    std::fs::remove_file(&path).expect("remove temporary inline image");
    bytes
}

fn disk() -> (Arc<MemDisk<TaskList>>, u64) {
    let bytes = image();
    let cap = bytes.len() as u64 / u64::from(SECTOR);
    let disk = MemDisk::new(SECTOR, cap);
    disk.submit_sync(&mut BlockRequest {
        op: BlockOp::Write, start_block: 0, len_blocks: cap as u32,
        buffer: bytes, ..Default::default()
    }).expect("load inline image");
    (disk, cap)
}

fn mount(disk: Arc<MemDisk<TaskList>>) -> (Arc<ext4::rootfs::Ext4Mount>, Arc<SuperBlock>) {
    common::boot_hosted_pmm();
    let dev: Arc<dyn BlockDevice> = disk;
    let mount = ext4::rootfs::Ext4Mount::open(dev).expect("mount inline image");
    let fs: Arc<dyn FileSystem> = mount.clone();
    let sb = common::realize_sb(fs.clone(), fs.root(), 0xE471_1A11, String::from("ext4"));
    (mount, sb)
}

fn dump(disk: &Arc<MemDisk<TaskList>>, cap: u64) -> Vec<u8> {
    let mut req = BlockRequest {
        op: BlockOp::Read, start_block: 0, len_blocks: cap as u32,
        buffer: alloc::vec![0; cap as usize * SECTOR as usize], ..Default::default()
    };
    disk.submit_sync(&mut req).expect("snapshot inline image");
    req.buffer
}

fn ino(m: &ext4::rootfs::Ext4Mount, path: &[u8]) -> u32 {
    m.state().mount.lookup_path(path).expect("lookup path")
}

fn is_inline(m: &ext4::rootfs::Ext4Mount, ino: u32) -> bool {
    m.state().mount.read_inode(ino).expect("read directory inode").i_flags & INLINE != 0
}

#[test]
fn same_parent_rename_converts_inline_directory_without_losing_source() {
    let (disk, cap) = disk();
    let (m, sb) = mount(disk.clone());
    let dir = ino(&m, b"/inline");
    assert!(is_inline(&m, dir), "fixture directory starts inline");

    let source = m.state().create_at(b"/inline/s", 0o600).expect("create source");
    let source_ino = source.ino() as u32;
    let mut destination = b"/inline/".to_vec();
    destination.extend(core::iter::repeat(b'x').take(240));
    m.state().rename_at(b"/inline/s", &destination).expect("rename across conversion");

    assert_eq!(ino(&m, &destination), source_ino, "rename preserves inode identity");
    assert!(m.state().mount.lookup_path(b"/inline/s").is_err(), "old name removed");
    assert!(!is_inline(&m, dir), "destination insertion converted the directory");

    sb.sync_filesystem().expect("sync converted directory");
    common::unmount(&sb);
    drop(source); drop(sb); drop(m);
    let (m, sb) = mount(disk.clone());
    assert_eq!(ino(&m, &destination), source_ino, "converted rename survives remount");
    common::unmount(&sb);
    drop(sb); drop(m);
    assert_eq!(common::fsck::e2fsck_clean(&dump(&disk, cap)), Some(true));
}

#[test]
fn create_in_inline_parent_stays_clean() {
    let (disk, cap) = disk();
    let (m, sb) = mount(disk.clone());
    let a = ino(&m, b"/a");
    let b = ino(&m, b"/b");
    assert!(is_inline(&m, a));
    let (b_before, b_off) = m.state().mount.read_inode_bytes(b).unwrap();
    let source = m.state().create_at(b"/a/source", 0o600).expect("create source");
    assert_eq!(ino(&m, b"/a/source"), source.ino() as u32);
    assert!(m.state().mount.lookup_path(b"/b/source").is_err());
    let b_after = m.state().mount.read_inode_bytes(b).unwrap().0;
    assert_eq!(b_after, b_before, "creating in /a changed the adjacent /b inode slot");
    sb.sync_filesystem().expect("sync create");
    common::unmount(&sb);
    drop(sb); drop(m);
    let home = dump(&disk, cap);
    assert_eq!(&home[b_off as usize..b_off as usize + b_before.len()], &b_before,
        "checkpoint home changed the adjacent /b inode slot");
    let (m, sb) = mount(disk.clone());
    assert_eq!(m.state().mount.read_inode_bytes(b).unwrap().0, b_before,
        "checkpoint changed the adjacent /b inode slot");
    common::unmount(&sb);
    drop(sb); drop(m);
    assert_eq!(common::fsck::e2fsck_clean(&dump(&disk, cap)), Some(true));
}

#[test]
fn inline_parents_preserve_link_rename_rmdir_lifecycle() {
    let (disk, cap) = disk();
    let (m, sb) = mount(disk.clone());
    let a = ino(&m, b"/a");
    let b = ino(&m, b"/b");
    assert!(is_inline(&m, a) && is_inline(&m, b), "both parents start inline");
    let a_links = m.state().mount.read_inode(a).unwrap().links_count;
    let b_links = m.state().mount.read_inode(b).unwrap().links_count;

    let source = m.state().create_at(b"/a/source", 0o600).expect("create source");
    let source_ino = source.ino() as u32;
    m.state().link_at(b"/a/source", b"/a/alias").expect("link in inline directory");
    m.state().rename_at(b"/a/source", b"/b/source").expect("rename between inline directories");
    assert_eq!(ino(&m, b"/a/alias"), source_ino);
    assert_eq!(ino(&m, b"/b/source"), source_ino);
    m.state().unlink_at(b"/a/alias").expect("unlink inline alias");

    m.state().mkdir_at(b"/a/sub", 0o700).expect("mkdir in inline parent");
    let sub = ino(&m, b"/a/sub");
    m.state().rename_at(b"/a/sub", b"/b/sub").expect("rename directory between inline parents");
    let sub_inode = m.state().mount.read_inode(sub).expect("read moved directory");
    assert_eq!(m.state().mount.lookup_in_dir(&sub_inode, b"..").unwrap(), b,
        "moved directory points at its new parent");
    assert_eq!(m.state().mount.read_inode(a).unwrap().links_count, a_links);
    assert_eq!(m.state().mount.read_inode(b).unwrap().links_count, b_links + 1);
    m.state().rmdir_at(b"/b/sub").expect("remove moved directory");
    assert_eq!(m.state().mount.read_inode(b).unwrap().links_count, b_links);
    assert!(is_inline(&m, a) && is_inline(&m, b), "bounded lifecycle remains inline");

    sb.sync_filesystem().expect("sync inline lifecycle");
    common::unmount(&sb);
    drop(source); drop(sb); drop(m);
    let (m, sb) = mount(disk.clone());
    assert_eq!(ino(&m, b"/b/source"), source_ino, "renamed file survives remount");
    assert!(m.state().mount.lookup_path(b"/a/source").is_err());
    assert!(m.state().mount.lookup_path(b"/a/alias").is_err());
    assert!(m.state().mount.lookup_path(b"/b/sub").is_err());
    assert_eq!(m.state().mount.read_inode(a).unwrap().links_count, a_links);
    assert_eq!(m.state().mount.read_inode(b).unwrap().links_count, b_links);
    common::unmount(&sb);
    drop(sb); drop(m);
    assert_eq!(common::fsck::e2fsck_clean(&dump(&disk, cap)), Some(true));
}
