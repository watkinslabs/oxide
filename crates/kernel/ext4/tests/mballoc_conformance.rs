//! Allocation order, exhaustion and bitmap accounting on four block groups.
//! Each allocation unit here is one filesystem block.
extern crate alloc;
mod common;

use common::crash::CrashDisk;
use ext4::{Mount, MountError};
use std::{fs, process::Command};

const GROUPS: u32 = 4;
const BLOCKS_PER_GROUP: u32 = 256;
const GOAL: u32 = 1;
const SECTOR: u32 = 512;

fn format_image(block_size: u32) -> Vec<u8> {
    let path = std::env::temp_dir().join(format!("oxide-mballoc-{}-{block_size}.img", std::process::id()));
    let file = fs::File::create_new(&path).expect("create private block allocator fixture");
    file.set_len(u64::from(block_size * BLOCKS_PER_GROUP * GROUPS)).unwrap();
    let result = Command::new("mke2fs").args(["-q", "-F", "-t", "ext4", "-b"])
        .arg(block_size.to_string()).arg("-g").arg(BLOCKS_PER_GROUP.to_string())
        .args(["-m", "0", "-N", "64", "-O", "none,extent,64bit,filetype"])
        .arg(&path).output();
    let image = fs::read(&path);
    fs::remove_file(path).unwrap();
    let mkfs = result.expect("mke2fs required for multi-group allocator fixtures");
    assert!(mkfs.status.success(), "mke2fs: {}", String::from_utf8_lossy(&mkfs.stderr));
    image.unwrap()
}

/// Read the free-block list straight from persisted group bitmaps. Metadata and
/// any padding beyond the final physical block cannot appear in the result.
fn free_by_group(m: &Mount, image: &[u8]) -> Vec<Vec<u64>> {
    (0..m.sb.group_count()).map(|group| {
        let desc = m.group_desc(group).unwrap();
        let byte = (desc.block_bitmap * u64::from(m.sb.block_size)) as usize;
        let first = u64::from(m.sb.first_data_block) + u64::from(group * m.sb.blocks_per_group);
        let end = (first + u64::from(m.sb.blocks_per_group)).min(m.sb.blocks_count());
        let free: Vec<_> = (first..end).filter(|block| {
            let bit = (block - first) as usize;
            image[byte + bit / 8] & (1 << (bit % 8)) == 0
        }).collect();
        assert_eq!(free.len(), desc.free_clusters_count as usize, "group {group} bitmap/count");
        free
    }).collect()
}

fn check_layout(block_size: u32) {
    let image = format_image(block_size);
    let disk = CrashDisk::new(&image, SECTOR);
    let m = Mount::open(disk.clone()).unwrap();
    assert_eq!(m.sb.group_count(), GROUPS);
    let initial = free_by_group(&m, &image);
    drop(image);

    // Allocate through the goal group, its successors and the wrapped prefix.
    m.begin_batch();
    for offset in 0..GROUPS {
        let group = ((GOAL + offset) % GROUPS) as usize;
        assert!(!initial[group].is_empty());
        for &expected in &initial[group] {
            assert_eq!(m.alloc_block_nofail(GOAL), Ok(expected), "block size {block_size}, group {group}");
        }
    }
    assert_eq!(m.state_free_blocks(), 0);
    assert_eq!(m.alloc_block_nofail(GOAL), Err(MountError::NoSpace));
    m.commit_batch().unwrap();

    // Free eight disjoint runs in the goal group and verify every group's
    // bitmap. Each surrounding allocated block must remain allocated.
    let mut expected = vec![Vec::new(); GROUPS as usize];
    let goal = &initial[GOAL as usize];
    m.begin_batch();
    for part in goal.chunks_exact(goal.len() / 8).take(8) {
        let run = &part[1..5];
        assert!(run.windows(2).all(|b| b[1] == b[0] + 1));
        for &block in run {
            m.free_block(block).unwrap();
            expected[GOAL as usize].push(block);
        }
    }
    m.commit_batch().unwrap();
    drop(m);
    let reopened = Mount::open(disk.clone()).unwrap();
    assert_eq!(free_by_group(&reopened, &disk.snapshot()), expected);
    assert_eq!(reopened.sb.free_blocks_count, expected[GOAL as usize].len() as u64);
    for &block in &expected[GOAL as usize] {
        assert_eq!(reopened.alloc_block_nofail(GOAL), Ok(block));
    }
    assert_eq!(reopened.alloc_block_nofail(GOAL), Err(MountError::NoSpace));
}

#[test]
fn goal_group_wraparound_exhaustion_and_free_ranges() {
    for block_size in [1024, 4096, 65536] { check_layout(block_size); }
}
