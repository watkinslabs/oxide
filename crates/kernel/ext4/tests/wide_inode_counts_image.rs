//! Synthetic encoded-count states exercise real mutation and quota boundaries.
//! These bounded fixtures do not qualify multi-terabyte filesystem media.
extern crate alloc;
mod common;
use std::sync::Arc;
use block::{BlockDevice, BlockRequest, MemDisk};
use ext4::{Mount, inode::EXT4_HUGE_FILE_FL};
use vfs::fs::FileSystem;

const CASES: [(u64, bool); 4] = [((1 << 32) - 2, false), ((1 << 32) + 8, false),
    ((1 << 48) + 8, true), (42, true)];

fn disk(image: &[u8]) -> Arc<dyn BlockDevice> {
    let disk = MemDisk::<sync::TaskList>::new(512, image.len() as u64 / 512);
    disk.submit_sync(&mut BlockRequest::new_write(0, image.len() as u32 / 512, image.to_vec())).unwrap();
    disk
}

fn seed_count(m: &Mount, ino: u32, sectors: u64, huge: bool) {
    assert!(m.sb.has_huge_file());
    let (mut raw, _) = m.read_inode_bytes(ino).unwrap();
    let encoded = if huge { sectors / u64::from(m.sb.block_size / 512) } else { sectors };
    assert!(encoded < 1 << 48);
    raw[0x1c..0x20].copy_from_slice(&(encoded as u32).to_le_bytes());
    raw[0x74..0x76].copy_from_slice(&((encoded >> 32) as u16).to_le_bytes());
    let flags = u32::from_le_bytes(raw[0x20..0x24].try_into().unwrap()) & !EXT4_HUGE_FILE_FL;
    raw[0x20..0x24].copy_from_slice(&(flags | if huge { EXT4_HUGE_FILE_FL } else { 0 }).to_le_bytes());
    m.write_inode_bytes(ino, &raw).unwrap();
    assert_eq!(m.read_inode(ino).unwrap().i_blocks, sectors);
}

fn file_acl(m: &Mount, ino: u32) -> u64 {
    let (raw, _) = m.read_inode_bytes(ino).unwrap();
    u64::from(u32::from_le_bytes(raw[0x68..0x6c].try_into().unwrap()))
        | u64::from(u16::from_le_bytes(raw[0x76..0x78].try_into().unwrap())) << 32
}

fn assert_count(m: &Mount, ino: u32, sectors: u64) {
    let (raw, _) = m.read_inode_bytes(ino).unwrap();
    let encoded = u64::from(u32::from_le_bytes(raw[0x1c..0x20].try_into().unwrap()))
        | u64::from(u16::from_le_bytes(raw[0x74..0x76].try_into().unwrap())) << 32;
    let huge = u32::from_le_bytes(raw[0x20..0x24].try_into().unwrap()) & EXT4_HUGE_FILE_FL != 0;
    let actual = encoded * if huge { u64::from(m.sb.block_size / 512) } else { 1 };
    assert_eq!(actual, sectors);
    assert_eq!(m.read_inode(ino).unwrap().i_blocks, sectors);
    assert_eq!(huge, sectors >= 1 << 48, "writers choose canonical units");
}

#[test]
fn append_and_punch_preserve_wide_count_deltas_and_reopen() {
    for (sectors, huge) in CASES {
        let disk = disk(include_bytes!("mini-j.img"));
        let m = Mount::open(disk.clone()).unwrap();
        let ino = m.create_file(2, b"wide-mapping", 0o600, 0, 0).unwrap();
        seed_count(&m, ino, sectors, huge);
        let bs = m.sb.block_size as usize;
        m.append_block(ino, &vec![0x9c; bs]).unwrap();
        assert_count(&m, ino, sectors + bs as u64 / 512);
        assert_eq!(m.read_file_block(&m.read_inode(ino).unwrap(), 0).unwrap(), vec![0x9c; bs]);
        m.punch_hole_inode(ino, 0, bs as u64).unwrap();
        assert_count(&m, ino, sectors);
        drop(m);
        assert_count(&Mount::open(disk).unwrap(), ino, sectors);
    }
}

#[test]
fn external_xattr_attach_detach_preserves_wide_count_and_reopen() {
    for (sectors, huge) in CASES {
        let disk = disk(include_bytes!("mini-j.img"));
        let m = Mount::open(disk.clone()).unwrap();
        let ino = m.create_file(2, b"wide-xattr", 0o600, 0, 0).unwrap();
        seed_count(&m, ino, sectors, huge);
        let values = vec![(String::from("user.wide"), vec![0xa5; 700])];
        m.store_xattrs(ino, &values).unwrap();
        assert_ne!(file_acl(&m, ino), 0);
        assert_count(&m, ino, sectors + u64::from(m.sb.block_size / 512));
        drop(m);
        let m = Mount::open(disk.clone()).unwrap();
        let store = vfs::SimpleXattrs::new();
        m.load_xattrs(ino, &store).unwrap();
        assert_eq!(store.get("user.wide"), Some(values[0].1.clone()));
        m.store_xattrs(ino, &[]).unwrap();
        assert_eq!(file_acl(&m, ino), 0);
        assert_count(&m, ino, sectors);
        drop(m);
        assert_count(&Mount::open(disk).unwrap(), ino, sectors);
    }
}

#[test]
fn allocation_and_xattr_crossing_low_word_keep_exact_persistent_quota_delta() {
    common::boot_hosted_pmm();
    let mut image = common::project_quota::image();
    let offset = 1024 + 0x64;
    let flags = u32::from_le_bytes(image[offset..offset + 4].try_into().unwrap());
    image[offset..offset + 4].copy_from_slice(&(flags | ext4::superblock::RO_COMPAT_HUGE_FILE).to_le_bytes());
    let disk = disk(&image);
    let fs = ext4::rootfs::Ext4Mount::open(disk.clone()).unwrap();
    assert!(!fs.state().mount.sb.has_metadata_csum());
    let filesystem: Arc<dyn FileSystem> = fs.clone();
    let root = filesystem.root();
    let sb = common::realize_sb_result(filesystem, root, 0xE471_3676, String::from("ext4")).unwrap();
    let inode = fs.state().create_at(b"/wide-quota", 0o600).unwrap();
    let ino = inode.ino() as u32;
    let m = &fs.state().mount;
    let sectors = (1 << 32) - 2;
    seed_count(m, ino, sectors, false);
    let qid = vfs::Kqid::project(0);
    let before = vfs::quota_getquota(&sb, qid).unwrap().dqb_curspace;
    let bs = m.sb.block_size as usize;
    m.append_block(ino, &vec![0x4b; bs]).unwrap();
    assert_count(m, ino, sectors + bs as u64 / 512);
    assert_eq!(vfs::quota_getquota(&sb, qid).unwrap().dqb_curspace, before + bs as u64);
    let values = vec![(String::from("user.wide"), vec![0x81; 700])];
    m.store_xattrs(ino, &values).unwrap();
    assert_count(m, ino, sectors + 2 * bs as u64 / 512);
    assert_eq!(vfs::quota_getquota(&sb, qid).unwrap().dqb_curspace, before + 2 * bs as u64);
    m.store_xattrs(ino, &[]).unwrap();
    m.punch_hole_inode(ino, 0, bs as u64).unwrap();
    assert_count(m, ino, sectors);
    assert_eq!(vfs::quota_getquota(&sb, qid).unwrap().dqb_curspace, before);
    vfs::quota_sync(&sb, vfs::QuotaType::Project).unwrap();
    sb.sync_fs(true).unwrap();
    drop(inode);
    drop(sb);
    drop(fs);
    // A separate mount/backend reads the committed quota record from the same media.
    let fresh = ext4::rootfs::Ext4Mount::open(disk).unwrap();
    let filesystem: Arc<dyn FileSystem> = fresh.clone();
    let root = filesystem.root();
    let fresh_sb = common::realize_sb_result(filesystem, root, 0xE471_3677, String::from("ext4")).unwrap();
    assert_eq!(vfs::quota_getquota(&fresh_sb, qid).unwrap().dqb_curspace, before);
}
