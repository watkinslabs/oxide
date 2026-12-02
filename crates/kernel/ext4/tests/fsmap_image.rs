//! Focused `FS_IOC_GETFSMAP` backend contract over a real ext4 image.

extern crate alloc;
mod common;

use alloc::string::String;
use alloc::sync::Arc;
use block::{BlockDevice, BlockOp, BlockRequest, MemDisk};
use core::sync::atomic::{AtomicU32, Ordering};
use std::{fs, process::Command};
use sync::TaskList;
use vfs::file_ops::{FsmapKey, FsmapRecord, FsmapRequest, FMH_OF_DEV_T,
    FMR_OF_SPECIAL_OWNER};
use vfs::fs::FileSystem;
use vfs::{Dentry, File, OpenFlags};

const IMAGE: &[u8] = include_bytes!("mini-j.img");
const SECTOR: u32 = 512;

fn open_image(image: Vec<u8>, dev: u64) -> (vfs::FileRef, Arc<vfs::SuperBlock>) {
    common::boot_hosted_pmm();
    let cap = image.len() as u64 / u64::from(SECTOR);
    let disk: Arc<MemDisk<TaskList>> = MemDisk::new(SECTOR, cap);
    let mut request = BlockRequest { op: BlockOp::Write, start_block: 0,
        len_blocks: cap as u32, buffer: image, ..Default::default() };
    disk.submit_sync(&mut request).expect("seed ext4 image");
    let mount = ext4::rootfs::Ext4Mount::open(disk as Arc<dyn BlockDevice>)
        .expect("mount ext4 image");
    let fs: Arc<dyn FileSystem> = mount;
    let root_inode = fs.root();
    let sb = common::realize_sb(fs, root_inode.clone(), dev,
        String::from("ext4"));
    let inode = root_inode.expect("root inode");
    let root = Dentry::new_root(Arc::clone(&inode));
    (File::new(Arc::clone(&inode), root, OpenFlags::O_RDONLY), sb)
}

fn open_root() -> (vfs::FileRef, Arc<vfs::SuperBlock>) {
    open_image(IMAGE.to_vec(), 0xE471_F5A0)
}

struct TempImage(std::path::PathBuf);
impl Drop for TempImage { fn drop(&mut self) { let _ = fs::remove_file(&self.0); } }

fn format_image(name: &str, bytes: u64, args: &[&str]) -> Vec<u8> {
    static SEQ: AtomicU32 = AtomicU32::new(0);
    let path = std::env::temp_dir().join(format!("oxide-fsmap-{name}-{}-{}.img",
        std::process::id(), SEQ.fetch_add(1, Ordering::Relaxed)));
    let image = TempImage(path);
    fs::File::create_new(&image.0).expect("create private fsmap image")
        .set_len(bytes).expect("size fsmap image");
    let output = Command::new("mke2fs").args(args).arg(&image.0).output()
        .expect("mke2fs required for fsmap fixture");
    assert!(output.status.success(), "mke2fs: {}", String::from_utf8_lossy(&output.stderr));
    fs::read(&image.0).expect("read fsmap fixture")
}

fn full(count: u32) -> FsmapRequest {
    FsmapRequest { count, high: FsmapKey { device: u32::MAX,
        flags: u32::MAX, physical: u64::MAX, owner: u64::MAX,
        offset: u64::MAX, length: u64::MAX }, ..Default::default() }
}

fn collect(file: &vfs::File, request: FsmapRequest)
    -> (vfs::file_ops::FsmapSummary, Vec<FsmapRecord>)
{
    let mut records = Vec::new();
    let summary = file.getfsmap(&request, &mut |record| {
        records.push(record);
        Ok(true)
    }).expect("getfsmap");
    (summary, records)
}

#[test]
fn fsmap_count_stream_and_continuation_match_linux_contract() {
    let (file, _sb) = open_root();
    let (counted, none) = collect(&file, full(0));
    assert!(none.is_empty(), "count-only query must not format records");
    assert!(counted.complete);
    assert!(counted.entries > 4, "fixture must exercise gaps and fixed metadata");

    let (all, records) = collect(&file, full(counted.entries));
    assert!(all.complete);
    assert_eq!(all.oflags, FMH_OF_DEV_T);
    assert_eq!(all.entries as usize, records.len());
    assert_eq!(all.entries, counted.entries);
    for record in &records {
        assert_eq!(record.flags, FMR_OF_SPECIAL_OWNER);
        assert_eq!(record.offset, 0);
        assert_ne!(record.length, 0);
    }
    for pair in records.windows(2) {
        assert!((pair[0].device, pair[0].physical + pair[0].length)
            <= (pair[1].device, pair[1].physical), "records overlap or regress");
    }
    let owners: Vec<u64> = records.iter().map(|record| record.owner).collect();
    for owner in [1, 2, (u64::from(b'X') << 32) | 1,
        (u64::from(b'X') << 32) | 5, (u64::from(b'f') << 32) | 1,
        (u64::from(b'f') << 32) | 3, (u64::from(b'f') << 32) | 4]
    {
        assert!(owners.contains(&owner), "missing Linux fsmap owner {owner:#x}");
    }

    let (page, first) = collect(&file, full(3));
    assert!(!page.complete, "full userspace array is successful pagination");
    assert_eq!(first.len(), 3);
    let last = *first.last().unwrap();
    let mut next = full(u32::MAX);
    next.low = FsmapKey { device: last.device, flags: last.flags,
        physical: last.physical, owner: last.owner, offset: last.offset,
        length: last.length };
    let (_, second) = collect(&file, next);
    assert!(second.first().is_none_or(|record|
        (record.device, record.physical) >= (last.device, last.physical + last.length)));
}

#[test]
fn fsmap_rejects_non_linux_input_keys() {
    let (file, _sb) = open_root();
    let mut request = full(1);
    request.iflags = 1;
    assert_eq!(file.getfsmap(&request, &mut |_| Ok(true)), Err(vfs::VfsError::Einval));
    request.iflags = 0;
    request.low.device = 0xDEAD_BEEF;
    assert_eq!(file.getfsmap(&request, &mut |_| Ok(true)), Err(vfs::VfsError::Einval));
    request.low.device = 0;
    request.low.physical = u64::MAX;
    request.high.device = 0;
    request.high.owner = 0;
    assert_eq!(file.getfsmap(&request, &mut |_| Ok(true)), Err(vfs::VfsError::Einval));
}

#[test]
fn fsmap_cross_group_meta_bg_and_bigalloc_geometry() {
    let meta = format_image("meta", 32 * 1024 * 1024, &[
        "-q", "-F", "-t", "ext4", "-b", "1024", "-g", "1024", "-N", "512",
        "-I", "256", "-m", "0", "-O",
        "none,extent,64bit,filetype,metadata_csum,meta_bg,sparse_super,flex_bg,^resize_inode",
        "-G", "16", "-E", "lazy_itable_init=0,lazy_journal_init=0",
    ]);
    let (file, _sb) = open_image(meta, 0xE471_F5A1);
    let (_, records) = collect(&file, full(u32::MAX));
    assert!(records.windows(2).all(|pair| (pair[0].device,
        pair[0].physical + pair[0].length) <= (pair[1].device, pair[1].physical)));
    assert!(records.iter().any(|record| record.owner == 1
        && (1..32).any(|group| record.physical < group * 1024 * 1024
            && record.physical + record.length > group * 1024 * 1024)),
        "free-space coalescing must cross an otherwise empty group boundary");

    let big = format_image("bigalloc", 32 * 1024 * 1024, &[
        "-q", "-F", "-t", "ext4", "-b", "4096", "-C", "16384", "-g", "4096",
        "-N", "256", "-I", "256", "-m", "0", "-O",
        "none,extent,64bit,filetype,bigalloc,metadata_csum,has_journal",
        "-E", "lazy_itable_init=0,lazy_journal_init=0",
    ]);
    let (file, _sb) = open_image(big, 0xE471_F5A2);
    let (_, records) = collect(&file, full(u32::MAX));
    let free = records.iter().find(|record| record.owner == 1).expect("BIGALLOC free run");
    assert_eq!(free.physical % 16_384, 0);
    assert_eq!(free.length % 16_384, 0);
}
