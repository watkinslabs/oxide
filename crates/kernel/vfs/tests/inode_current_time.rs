//! `current_time` / `inode_set_ctime_current`: the candidate
//! wall-clock timestamp is floored to the inode's superblock `s_time_gran`
//! before it is stamped, so no sub-granularity precision is recorded. An
//! SB-less inode keeps full ns precision. Reuses `SuperBlock::timestamp_truncate`
//! (no duplicate rounding math).

use std::sync::Arc;

mod common;

use vfs::fs::FileSystem;
use vfs::inode::InodeBuilder;
use vfs::inode_times::{current_time, current_time_on, inode_set_ctime_current};
use vfs::timespec::NSEC_PER_SEC;
use vfs::{default_file_ops, default_inode_ops, mk_mode, FileType, InodeRef, SuperBlock, Timespec64};

/// Backend with a name only — the test exercises SB granularity, not storage.
struct TFs;
impl FileSystem for TFs {
    fn name(&self) -> &str { "tfs" }
}

fn sb_with_gran(gran: u32) -> Arc<SuperBlock> {
    let sb = common::realize_sb(Arc::new(TFs), None, 0x77, String::from("tfs"));
    sb.set_time_gran(gran);
    sb
}

/// Regular-file inode that reports a given owning superblock (or none).
fn node(sb: Option<&Arc<SuperBlock>>) -> InodeRef {
    let mut b = InodeBuilder::new(1, mk_mode(FileType::Regular, 0o644), default_inode_ops(), default_file_ops());
    if let Some(s) = sb { b = b.sb(Arc::downgrade(s)); }
    b.build()
}

#[test]
fn coarse_gran_floors_subsecond() {
    let sb = sb_with_gran(1_000_000); // 1 ms
    let node = node(Some(&sb));
    let t = 7 * NSEC_PER_SEC as u64 + 123_456_789;
    // 123_456_789 ns floored to a 1 ms (1_000_000 ns) multiple = 123_000_000.
    assert_eq!(current_time(&node, t), Timespec64::new(7, 123_000_000));
}

#[test]
fn ns_gran_is_identity() {
    let sb = sb_with_gran(1); // ns precision
    let node = node(Some(&sb));
    let t = 9 * NSEC_PER_SEC as u64 + 42;
    assert_eq!(current_time(&node, t), Timespec64::new(9, 42));
}

#[test]
fn sb_less_inode_keeps_full_precision() {
    let node = node(None);
    let t = 3 * NSEC_PER_SEC as u64 + 999;
    assert_eq!(current_time(&node, t), Timespec64::new(3, 999),
        "anon inode has no s_time_gran to floor to");
}

#[test]
fn explicit_superblock_snapshot_does_not_reacquire_the_inode_owner() {
    let sb = sb_with_gran(1_000_000);
    let node = node(None);
    let t = 3 * NSEC_PER_SEC as u64 + 123_456_789;
    assert!(node.i_sb().is_none(), "positive control inode has no implicit owner");
    assert_eq!(current_time_on(Some(&sb), t), Timespec64::new(3, 123_000_000),
        "the caller's pinned superblock supplies timestamp policy");
}

#[test]
fn set_ctime_current_returns_floored_value() {
    let sb = sb_with_gran(1_000); // 1 µs
    let node = node(Some(&sb));
    let t = 5 * NSEC_PER_SEC as u64 + 654_321;
    // Stamp + report: the returned ctime equals current_time (floored to µs).
    assert_eq!(inode_set_ctime_current(&node, t), Timespec64::new(5, 654_000));
}
