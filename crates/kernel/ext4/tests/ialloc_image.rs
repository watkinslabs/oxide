//! P7b-04 integration: create_file + unlink against mini.img.

extern crate alloc;
use alloc::sync::Arc;

use block::{BlockDevice, BlockOp, BlockRequest, MemDisk};
use sync::TaskList;

const IMAGE: &[u8] = include_bytes!("mini.img");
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

#[test]
fn create_file_visible_to_lookup() {
    let disk = build_disk();
    let m = ext4::Mount::open(disk).unwrap();
    let n = m.create_file(2, b"newfile", 0o644, 0, 0).unwrap();
    let got = m.lookup_path(b"/newfile").unwrap();
    assert_eq!(got, n);
    let inode = m.read_inode(n).unwrap();
    assert!(inode.is_reg());
    assert_eq!(inode.size, 0);
    assert_eq!(inode.links_count, 1);
}

#[test]
fn create_then_append_then_read() {
    let disk = build_disk();
    let m = ext4::Mount::open(disk).unwrap();
    let n = m.create_file(2, b"data.bin", 0o644, 0, 0).unwrap();
    let bs = m.sb.block_size as usize;
    let payload: std::vec::Vec<u8> = (0..bs).map(|i| (i & 0xFF) as u8).collect();
    m.append_block(n, &payload).unwrap();
    let inode = m.read_inode(n).unwrap();
    assert_eq!(inode.size, bs as u64);
    let blk = m.read_file_block(&inode, 0).unwrap();
    assert_eq!(blk, payload);
}

#[test]
fn unlink_frees_inode_and_blocks() {
    let disk = build_disk();
    let m = ext4::Mount::open(disk).unwrap();
    let pre_blocks = m.state_free_blocks();
    let pre_inodes = m.state_free_inodes();
    let n = m.create_file(2, b"toremove", 0o644, 0, 0).unwrap();
    let bs = m.sb.block_size as usize;
    m.append_block(n, &std::vec![0u8; bs]).unwrap();
    m.append_block(n, &std::vec![0u8; bs]).unwrap();
    // Linux `ext4_unlink` drops the NAME and orphans the inode; the blocks and
    // the inode slot survive until `ext4_evict_inode` runs, so an fd still open
    // on the file keeps working.
    let out = m.unlink(2, b"toremove").unwrap();
    assert!(out.orphaned() && out.ino == n);
    assert!(m.lookup_path(b"/toremove").is_err(), "name is gone immediately");
    assert_eq!(m.read_sb_last_orphan().unwrap(), 0, "no-journal unlink leaves the disk orphan head empty");
    assert_eq!(m.read_inode(n).unwrap().links_count, 0);
    assert!(m.state_free_blocks() < pre_blocks, "blocks NOT reclaimed at unlink time");
    assert!(m.state_free_inodes() < pre_inodes, "inode slot NOT reclaimed at unlink time");
    // Eviction (`ext4_evict_inode`) is what returns the space.
    m.free_orphan_inode(n).unwrap();
    assert_eq!(m.state_free_blocks(), pre_blocks, "data blocks returned to pool");
    assert_eq!(m.state_free_inodes(), pre_inodes, "inode returned to pool");
    assert_eq!(m.read_sb_last_orphan().unwrap(), 0, "orphan list drained");
}

#[test]
fn create_symlink_fast_inline_target() {
    let disk = build_disk();
    let m = ext4::Mount::open(disk).unwrap();
    let target: &[u8] = b"/etc/passwd";
    let n = m.create_symlink(2, b"shortlink", target, 0, 0).unwrap();
    // lookup_path FOLLOWS symlinks (Linux link_path_walk, B668) and /etc/passwd
    // does not exist in mini.img, so resolve the dir entry WITHOUT following via
    // the parent to get the symlink inode itself (lstat-equivalent).
    let root = m.read_inode(2).unwrap();
    let got = m.lookup_in_dir(&root, b"shortlink").unwrap();
    assert_eq!(got, n);
    let inode = m.read_inode(n).unwrap();
    assert!(inode.is_link());
    assert_eq!(inode.size, target.len() as u64);
    assert_eq!(inode.links_count, 1);
    assert_eq!(inode.fast_symlink_target(), Some(target));
}

#[test]
fn short_symlink_eviction_releases_only_its_inode() {
    let m = ext4::Mount::open(build_disk()).unwrap();
    let free = (m.state_free_inodes(), m.state_free_blocks());
    let n = m.create_symlink(2, b"short", b"tmp.a81bff2", 0, 0).unwrap();
    assert!(m.unlink(2, b"short").unwrap().orphaned());
    m.free_orphan_inode(n).unwrap();
    assert_eq!(m.read_sb_last_orphan().unwrap(), 0);
    assert_eq!((m.state_free_inodes(), m.state_free_blocks()), free);
}

#[test]
fn create_symlink_slow_via_data_block() {
    let disk = build_disk();
    let m = ext4::Mount::open(disk).unwrap();
    // 80 B target ⇒ > I_BLOCK_LEN(60), forces slow path.
    let target: std::vec::Vec<u8> = (0..80).map(|i| b'A' + ((i % 26) as u8)).collect();
    let n = m.create_symlink(2, b"longlink", &target, 0, 0).unwrap();
    let inode = m.read_inode(n).unwrap();
    assert!(inode.is_link());
    assert_eq!(inode.size, target.len() as u64);
    assert!(inode.fast_symlink_target().is_none());
    let blk = m.read_file_block(&inode, 0).unwrap();
    assert_eq!(&blk[..target.len()], &target[..]);
}

#[test]
fn create_dir_has_block_and_is_linkable() {
    // Regression: a freshly created directory must have a data block
    // holding "." / ".." so subsequent dir_link into it succeeds. Pre-fix
    // create_dir left the new dir blockless (size 0) and any create inside
    // it (e.g. systemd's enable symlink into <target>.wants/) failed NotFound.
    let disk = build_disk();
    let m = ext4::Mount::open(disk).unwrap();
    let d = m.create_dir(2, b"subdir", 0o755, 0, 0).unwrap();
    let inode = m.read_inode(d).unwrap();
    assert!(inode.is_dir());
    assert_eq!(inode.size, m.sb.block_size as u64, "new dir has its initial . / .. block");
    let link = m.create_symlink(d, b"inside", b"/etc/passwd", 0, 0).unwrap();
    // Resolve without following (lookup_path would follow the dangling
    // /etc/passwd target); the entry must exist in the freshly-created subdir.
    let subdir = m.read_inode(d).unwrap();
    assert_eq!(m.lookup_in_dir(&subdir, b"inside").unwrap(), link);
}

#[test]
fn create_mknod_char_device_persists_rdev() {
    let disk = build_disk();
    let m = ext4::Mount::open(disk).unwrap();
    // /dev/null encoded as makedev(1,3) ⇒ small-dev = (major<<8) | minor.
    let rdev: u32 = (1u32 << 8) | 3;
    let n = m.create_mknod(2, b"nullnode", 0x2000 | 0o666, rdev, 0, 0).unwrap();
    let got = m.lookup_path(b"/nullnode").unwrap();
    assert_eq!(got, n);
    let inode = m.read_inode(n).unwrap();
    assert_eq!(inode.mode & 0xF000, 0x2000); // S_IFCHR
    assert_eq!(inode.size, 0);
    let stored = u32::from_le_bytes([inode.i_block[0], inode.i_block[1], inode.i_block[2], inode.i_block[3]]);
    assert_eq!(stored, rdev);
}

#[test]
fn create_mknod_fifo_no_rdev() {
    let disk = build_disk();
    let m = ext4::Mount::open(disk).unwrap();
    let n = m.create_mknod(2, b"myfifo", 0x1000 | 0o644, 0, 0, 0).unwrap();
    let inode = m.read_inode(n).unwrap();
    assert_eq!(inode.mode & 0xF000, 0x1000); // S_IFIFO
    assert_eq!(inode.links_count, 1);
}

#[test]
fn create_mknod_rejects_bad_type() {
    let disk = build_disk();
    let m = ext4::Mount::open(disk).unwrap();
    // mode = S_IFREG should not be accepted by mknod() ext4 helper.
    assert!(m.create_mknod(2, b"bogus", 0x8000 | 0o644, 0, 0, 0).is_err());
}

#[test]
fn create_anonymous_then_free_round_trip() {
    let disk = build_disk();
    let m = ext4::Mount::open(disk).unwrap();
    let pre_inodes = m.state_free_inodes();
    let pre_blocks = m.state_free_blocks();
    let n = m.create_anonymous(2, 0o600).unwrap();
    // Orphan: nlink=0, no dir entry.
    let inode = m.read_inode(n).unwrap();
    assert!(inode.is_reg());
    assert_eq!(inode.links_count, 0);
    assert!(m.lookup_path(b"/anon").is_err(), "no dir entry under root");
    // Write some data so there's at least one block to free.
    let bs = m.sb.block_size as usize;
    m.append_block(n, &std::vec![0xAB; bs]).unwrap();
    // Free the orphan — both the data block and the inode go back.
    m.free_orphan_inode(n).unwrap();
    assert_eq!(m.state_free_inodes(), pre_inodes, "inode reclaimed");
    assert_eq!(m.state_free_blocks(), pre_blocks, "data block reclaimed");
}

#[test]
fn free_orphan_inode_refuses_named_file() {
    let disk = build_disk();
    let m = ext4::Mount::open(disk).unwrap();
    let n = m.create_file(2, b"named", 0o644, 0, 0).unwrap();
    // create_file gives nlink=1. free_orphan_inode must be a no-op
    // here so a caller racing with linkat doesn't blow away a still-
    // named file.
    m.free_orphan_inode(n).unwrap();
    assert!(m.lookup_path(b"/named").is_ok(), "named file still visible");
    let inode = m.read_inode(n).unwrap();
    assert_eq!(inode.links_count, 1);
}

#[test]
fn create_persists_across_remount() {
    let disk = build_disk();
    {
        let m = ext4::Mount::open(disk.clone()).unwrap();
        m.create_file(2, b"persist", 0o644, 0, 0).unwrap();
    }
    let m2 = ext4::Mount::open(disk).unwrap();
    assert!(m2.lookup_path(b"/persist").is_ok(), "create survived remount");
}
