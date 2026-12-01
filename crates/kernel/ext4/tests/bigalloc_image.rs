//! Independent BIGALLOC media proof: stock mke2fs formats the image, Oxide
//! alone mutates it, Oxide reopens it, and stock e2fsck validates the result.

extern crate alloc;
mod common;

use alloc::string::String;
use common::{crash::{CrashDisk, CrashPoint}, fsck::e2fsck_clean};
use ext4::Mount;
use std::{fs, process::Command, sync::atomic::{AtomicU32, Ordering}};

const SECTOR: u32 = 512;
const IMAGE_BYTES: u64 = 32 * 1024 * 1024;

struct TempImage(std::path::PathBuf);

impl Drop for TempImage {
    fn drop(&mut self) { let _ = fs::remove_file(&self.0); }
}

fn format_bigalloc() -> Vec<u8> {
    static SEQ: AtomicU32 = AtomicU32::new(0);
    let path = std::env::temp_dir().join(format!("oxide-bigalloc-{}-{}.img",
        std::process::id(), SEQ.fetch_add(1, Ordering::Relaxed)));
    let image = TempImage(path);
    let file = fs::File::create_new(&image.0).expect("create private BIGALLOC image");
    file.set_len(IMAGE_BYTES).expect("size BIGALLOC image");
    drop(file);
    let output = Command::new("mke2fs").args([
        "-q", "-F", "-t", "ext4", "-b", "4096", "-C", "16384",
        "-g", "4096", "-N", "256", "-m", "0", "-O",
        "none,extent,64bit,filetype,bigalloc,metadata_csum,has_journal", "-E",
        "lazy_itable_init=0,lazy_journal_init=0",
    ]).arg(&image.0).output().expect("mke2fs required for BIGALLOC fixture");
    assert!(output.status.success(), "mke2fs: {}", String::from_utf8_lossy(&output.stderr));
    fs::read(&image.0).expect("read BIGALLOC fixture")
}

#[test]
fn linux_formatted_bigalloc_cluster_lifecycle_is_clean() {
    let disk = CrashDisk::new(&format_bigalloc(), SECTOR);
    let ino;
    let bs;
    let cluster_sectors;
    {
        let mount = Mount::open(disk.clone()).expect("mount Linux BIGALLOC image");
        assert!(mount.sb.has_bigalloc());
        assert_eq!(mount.sb.cluster_ratio, 4);
        bs = u64::from(mount.sb.block_size);
        cluster_sectors = mount.sb.sectors_per_cluster();
        ino = mount.create_file(2, b"clustered", 0o644, 0, 0).unwrap();

        mount.write_at(ino, 0, &vec![0x11; bs as usize]).unwrap();
        mount.write_at(ino, bs, &vec![0x22; bs as usize]).unwrap();
        assert_eq!(mount.read_inode(ino).unwrap().i_blocks, cluster_sectors,
            "two mappings in one physical cluster carry one charge");

        mount.write_at(ino, 4 * bs, &vec![0x44; bs as usize]).unwrap();
        assert_eq!(mount.read_inode(ino).unwrap().i_blocks, 2 * cluster_sectors);
        mount.punch_hole_inode(ino, bs, bs).unwrap();
        assert_eq!(mount.read_inode(ino).unwrap().i_blocks, 2 * cluster_sectors,
            "partial-cluster punch retains its allocation");
        mount.punch_hole_inode(ino, 0, bs).unwrap();
        assert_eq!(mount.read_inode(ino).unwrap().i_blocks, cluster_sectors,
            "last mapping releases the complete cluster");

        let before_xattr = mount.read_inode(ino).unwrap().i_blocks;
        mount.store_xattrs(ino, &[(String::from("user.external"), vec![0x5a; 300])]).unwrap();
        let with_xattr = mount.read_inode(ino).unwrap();
        let raw = mount.read_inode_bytes(ino).unwrap().0;
        let file_acl = u64::from(u32::from_le_bytes(raw[0x68..0x6c].try_into().unwrap()))
            | (u64::from(u16::from_le_bytes(raw[0x76..0x78].try_into().unwrap())) << 32);
        assert_ne!(file_acl, 0, "value must exercise an external xattr block");
        assert_eq!(with_xattr.i_blocks, before_xattr + cluster_sectors);
        mount.store_xattrs(ino, &[]).unwrap();
        assert_eq!(mount.read_inode(ino).unwrap().i_blocks, before_xattr);

        let deep = mount.create_file(2, b"deep", 0o644, 0, 0).unwrap();
        for index in 0..6u64 {
            mount.write_at(deep, index * 8 * bs, &vec![index as u8; bs as usize]).unwrap();
        }
        let deep_inode = mount.read_inode(deep).unwrap();
        assert!(ext4::parse_extent_header(&deep_inode.i_block).unwrap().depth >= 1);
        assert_eq!(deep_inode.i_blocks, 7 * cluster_sectors,
            "six data clusters plus one independently owned extent-node cluster");
        mount.punch_hole_inode(deep, 8 * bs, bs).unwrap();
        mount.punch_hole_inode(deep, 24 * bs, bs).unwrap();
        let collapsed = mount.read_inode(deep).unwrap();
        assert_eq!(ext4::parse_extent_header(&collapsed.i_block).unwrap().depth, 0);
        assert_eq!(collapsed.i_blocks, 4 * cluster_sectors,
            "inline collapse retires the metadata cluster and two data clusters");
    }

    {
        let reopened = Mount::open(disk.clone()).expect("reopen BIGALLOC image");
        let inode = reopened.read_inode(ino).unwrap();
        assert_eq!(inode.i_blocks, cluster_sectors);
        assert_eq!(reopened.read_file_block(&inode, 4).unwrap(), vec![0x44; bs as usize]);
        let deep = reopened.lookup_path(b"/deep").unwrap();
        assert_eq!(reopened.read_inode(deep).unwrap().i_blocks, 4 * cluster_sectors);
    }
    assert_eq!(e2fsck_clean(&disk.snapshot()), Some(true));
}

#[test]
fn bigalloc_journal_replays_published_cluster_allocation() {
    let disk = CrashDisk::new(&format_bigalloc(), SECTOR);
    let ino;
    let bs;
    let cluster_sectors;
    {
        let mount = Mount::open(disk.clone()).unwrap();
        bs = u64::from(mount.sb.block_size);
        cluster_sectors = mount.sb.sectors_per_cluster();
        ino = mount.create_file(2, b"recovered", 0o600, 0, 0).unwrap();
        mount.mark_state_dirty().unwrap();
        let journal = mount.extent_map(mount.sb.journal_inum).unwrap();
        let journal_lba = journal.iter().find_map(|&(logical, physical, len, _)|
            (logical == 0 && len != 0).then_some(physical)).expect("journal logical block zero");
        mount.begin_batch();
        disk.arm(journal_lba * bs / u64::from(SECTOR), CrashPoint::AfterPublish);
        mount.write_at(ino, 0, &vec![0x91; bs as usize]).unwrap();
        mount.commit_batch().unwrap();
        assert!(disk.crashed(), "test must cut power after journal publication");
    }

    let recovered = CrashDisk::new(&disk.snapshot(), SECTOR);
    {
        let mount = Mount::open(recovered.clone()).expect("replay BIGALLOC transaction");
        let inode = mount.read_inode(ino).unwrap();
        assert_eq!(inode.i_blocks, cluster_sectors);
        assert_eq!(mount.read_file_block(&inode, 0).unwrap(), vec![0x91; bs as usize]);
        mount.mark_state_clean().unwrap();
    }
    assert_eq!(e2fsck_clean(&recovered.snapshot()), Some(true));
}
