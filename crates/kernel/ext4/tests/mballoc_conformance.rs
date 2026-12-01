//! Allocation order, exhaustion and bitmap accounting on four block groups.
extern crate alloc;
mod common;

use common::{crash::CrashDisk, fsck::e2fsck_clean};
use ext4::{Mount, MountError};
use std::{fs, process::Command};

const GROUPS: u32 = 4;
const BLOCKS_PER_GROUP: u32 = 256;
const GOAL: u32 = 1;
const SECTOR: u32 = 512;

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
