//! Allocation order, exhaustion and bitmap accounting on four block groups.
extern crate alloc;
mod common;

use alloc::sync::Arc;
use common::{crash::CrashDisk, fsck::e2fsck_clean};
use ext4::{Mount, MountError};
use std::{fs::{self, File, OpenOptions}, io::{Read, Seek, SeekFrom, Write}, process::Command,
    sync::Mutex};
use block::{BlockDevice, BlockOp, BlockRequest, KResult};

const GROUPS: u32 = 4;
const BLOCKS_PER_GROUP: u32 = 256;
const GOAL: u32 = 1;
const SECTOR: u32 = 512;

struct FileDisk { file: Mutex<File>, blocks: u64 }

impl BlockDevice for FileDisk {
    fn block_size(&self) -> u32 { SECTOR }
    fn capacity_blocks(&self) -> u64 { self.blocks }
    fn submit_sync(&self, request: &mut BlockRequest) -> KResult<()> {
        let offset = request.start_block * u64::from(SECTOR);
        let len = (request.len_blocks * SECTOR) as usize;
        let mut file = self.file.lock().unwrap();
        file.seek(SeekFrom::Start(offset)).unwrap();
        match request.op {
            BlockOp::Read => {
                if request.buffer.len() < len { request.buffer.resize(len, 0); }
                file.read_exact(&mut request.buffer[..len]).unwrap();
            }
            BlockOp::Write => file.write_all(&request.buffer[..len]).unwrap(),
            _ => {}
        }
        Ok(())
    }
    fn flush(&self) -> KResult<()> { Ok(()) }
}

fn format_image(block_size: u32, cluster_ratio: u32) -> Vec<u8> {
    let path = std::env::temp_dir().join(format!("oxide-mballoc-{}-{block_size}-{cluster_ratio}.img",
        std::process::id()));
    let file = fs::File::create_new(&path).expect("create private block allocator fixture");
    // mke2fs interprets -g in allocation units: blocks normally, clusters on
    // BIGALLOC. Preserve four groups for either geometry.
    file.set_len(u64::from(block_size) * u64::from(BLOCKS_PER_GROUP)
        * u64::from(GROUPS) * u64::from(cluster_ratio)).unwrap();
    let mut command = Command::new("mke2fs");
    command.args(["-q", "-F", "-t", "ext4", "-b"])
        .arg(block_size.to_string()).arg("-g").arg(BLOCKS_PER_GROUP.to_string())
        .args(["-m", "0", "-N", "64"]);
    if cluster_ratio == 1 {
        command.args(["-O", "none,extent,64bit,filetype"]);
    } else {
        command.arg("-C").arg((block_size * cluster_ratio).to_string())
            .args(["-O", "none,extent,64bit,filetype,bigalloc"]);
    }
    let result = command.arg(&path).output();
    let image = fs::read(&path);
    fs::remove_file(path).unwrap();
    let mkfs = result.expect("mke2fs required for multi-group allocator fixtures");
    assert!(mkfs.status.success(), "mke2fs: {}", String::from_utf8_lossy(&mkfs.stderr));
    image.unwrap()
}

/// Read free allocation-unit starts straight from persisted group bitmaps.
/// Metadata and padding beyond the final physical block cannot appear.
fn free_by_group(m: &Mount, image: &[u8]) -> Vec<Vec<u64>> {
    (0..m.sb.group_count()).map(|group| {
        let desc = m.group_desc(group).unwrap();
        let byte = (desc.block_bitmap * u64::from(m.sb.block_size)) as usize;
        let first = u64::from(m.sb.first_data_block) + u64::from(group * m.sb.blocks_per_group);
        let end = (first + u64::from(m.sb.blocks_per_group)).min(m.sb.blocks_count());
        let ratio = u64::from(m.sb.cluster_ratio);
        let units = (end - first).div_ceil(ratio);
        let free: Vec<_> = (0..units).filter_map(|bit| {
            let index = bit as usize;
            (image[byte + index / 8] & (1 << (index % 8)) == 0)
                .then_some(first + bit * ratio)
        }).collect();
        assert_eq!(free.len(), desc.free_clusters_count as usize, "group {group} bitmap/count");
        free
    }).collect()
}

fn check_layout(block_size: u32, cluster_ratio: u32) {
    let image = format_image(block_size, cluster_ratio);
    let disk = CrashDisk::new(&image, SECTOR);
    let m = Mount::open(disk.clone()).unwrap();
    assert_eq!(m.sb.group_count(), GROUPS, "block size {block_size}, ratio {cluster_ratio}, bpg {}, cpg {}, blocks {}",
        m.sb.blocks_per_group, m.sb.clusters_per_group, m.sb.blocks_count());
    assert_eq!(m.sb.cluster_ratio, cluster_ratio);
    let initial = free_by_group(&m, &image);
    drop(image);

    // Allocate through the goal group, its successors and the wrapped prefix.
    m.begin_batch();
    for offset in 0..GROUPS {
        let group = ((GOAL + offset) % GROUPS) as usize;
        assert!(!initial[group].is_empty());
        for &expected in &initial[group] {
            assert_eq!(m.alloc_block_nofail(GOAL), Ok(expected),
                "block size {block_size}, ratio {cluster_ratio}, group {group}");
        }
    }
    assert_eq!(m.state_free_blocks(), 0);
    assert_eq!(m.alloc_block_nofail(GOAL), Err(MountError::NoSpace));
    m.commit_batch().unwrap();

    // Free eight disjoint allocation units in the goal group and verify every
    // group's bitmap. Surrounding clusters must remain allocated.
    let mut expected = vec![Vec::new(); GROUPS as usize];
    let goal = &initial[GOAL as usize];
    m.begin_batch();
    let stride = goal.len() / 8;
    assert_ne!(stride, 0);
    for part in goal.chunks(stride).take(8) {
        let block = part[part.len() / 2];
        m.free_block(block).unwrap();
        expected[GOAL as usize].push(block);
    }
    m.commit_batch().unwrap();
    drop(m);
    let reopened = Mount::open(disk.clone()).unwrap();
    assert_eq!(free_by_group(&reopened, &disk.snapshot()), expected);
    assert_eq!(reopened.sb.free_blocks_count,
        expected[GOAL as usize].len() as u64 * u64::from(cluster_ratio));
    for &block in &expected[GOAL as usize] {
        assert_eq!(reopened.alloc_block_nofail(GOAL), Ok(block));
    }
    assert_eq!(reopened.alloc_block_nofail(GOAL), Err(MountError::NoSpace));
    reopened.begin_batch();
    for &block in initial.iter().flatten() { reopened.free_block(block).unwrap(); }
    reopened.commit_batch().unwrap();
    drop(reopened);
    assert_eq!(e2fsck_clean(&disk.snapshot()), Some(true));
}

#[test]
fn goal_group_wraparound_exhaustion_and_free_ranges() {
    for block_size in [1024, 4096, 65536] { check_layout(block_size, 1); }
}

#[test]
fn eight_block_clusters_wrap_exhaust_and_reopen_cleanly() {
    for block_size in [1024, 4096, 65536] { check_layout(block_size, 8); }
}

#[test]
fn many_small_groups_build_system_zones_without_recursive_sorting() {
    let path = std::env::temp_dir().join(format!(
        "oxide-ext4-small-groups-{}.img", std::process::id()));
    let _ = fs::remove_file(&path);
    let file = File::create_new(&path).unwrap();
    file.set_len(512 * 1024 * 1024).unwrap();
    drop(file);
    let output = Command::new("mke2fs").args([
        "-q", "-F", "-t", "ext4", "-b", "4096", "-g", "256", "-m", "0",
    ]).arg(&path).output().expect("mke2fs required for small-group fixture");
    assert!(output.status.success(), "mke2fs: {}", String::from_utf8_lossy(&output.stderr));
    let file = OpenOptions::new().read(true).write(true).open(&path).unwrap();
    let blocks = file.metadata().unwrap().len() / u64::from(SECTOR);
    let mount = Mount::open(Arc::new(FileDisk { file: Mutex::new(file), blocks })).unwrap();
    assert_eq!(mount.sb.blocks_per_group, 256);
    assert_eq!(mount.sb.group_count(), 512);
    drop(mount);
    fs::remove_file(path).unwrap();
}

#[test]
fn sparse_wide_bigalloc_geometry_keeps_cluster_accounting_exact() {
    let path = std::env::temp_dir().join(format!(
        "oxide-ext4-wide-bigalloc-{}.img", std::process::id()));
    let _ = fs::remove_file(&path);
    let file = File::create_new(&path).unwrap();
    file.set_len(4 * 1024 * 1024 * 1024).unwrap();
    drop(file);
    let output = Command::new("mke2fs").args([
        "-q", "-F", "-t", "ext4", "-b", "4096", "-C", "1048576", "-g", "256",
        "-N", "4096", "-m", "0", "-O",
        "none,extent,64bit,filetype,bigalloc,metadata_csum,has_journal",
    ]).arg(&path).output().expect("mke2fs required for wide BIGALLOC fixture");
    assert!(output.status.success(), "mke2fs: {}", String::from_utf8_lossy(&output.stderr));

    let file = OpenOptions::new().read(true).write(true).open(&path).unwrap();
    let blocks = file.metadata().unwrap().len() / u64::from(SECTOR);
    let disk: Arc<dyn BlockDevice> = Arc::new(FileDisk { file: Mutex::new(file), blocks });
    let mount = Mount::open(disk.clone()).unwrap();
    assert_eq!(mount.sb.cluster_ratio, 256);
    assert_eq!(mount.sb.group_count(), 16);
    let initial = mount.state_free_blocks();
    let ino = mount.create_file(2, b"wide", 0o600, 0, 0).unwrap();
    let cluster_blocks = u64::from(mount.sb.cluster_ratio);
    mount.write_at(ino, 0, &[0x17; 4096]).unwrap();
    mount.write_at(ino, (cluster_blocks + 1) * 4096, &[0x29; 4096]).unwrap();
    assert_eq!(mount.read_inode(ino).unwrap().i_blocks, 2 * mount.sb.sectors_per_cluster());
    assert_eq!(mount.state_free_blocks(), initial - 2 * cluster_blocks);
    drop(mount);

    let reopened = Mount::open(disk).unwrap();
    assert_eq!(reopened.state_free_blocks(), initial - 2 * cluster_blocks);
    let inode = reopened.read_inode(ino).unwrap();
    assert_eq!(inode.i_blocks, 2 * reopened.sb.sectors_per_cluster());
    assert_eq!(reopened.read_file_block(&inode, 0).unwrap(), vec![0x17; 4096]);
    assert_eq!(reopened.read_file_block(&inode, cluster_blocks as u32 + 1).unwrap(), vec![0x29; 4096]);
    drop(reopened);

    let checked = Command::new("e2fsck").args(["-f", "-n"]).arg(&path)
        .output().expect("e2fsck required for wide BIGALLOC fixture");
    assert!(checked.status.success(), "e2fsck: {}{}",
        String::from_utf8_lossy(&checked.stdout), String::from_utf8_lossy(&checked.stderr));
    fs::remove_file(path).unwrap();
}
