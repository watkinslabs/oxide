//! `current_time` / `inode_set_ctime_current`: the candidate
//! wall-clock timestamp is floored to the inode's superblock `s_time_gran`
//! before it is stamped, so no sub-granularity precision is recorded. An
//! SB-less inode keeps full ns precision. Reuses `SuperBlock::timestamp_truncate`
//! (no duplicate rounding math).

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

mod common;

use vfs::fs::FileSystem;
use vfs::inode::InodeBuilder;
use vfs::inode_times::{current_time, current_time_on, inode_set_ctime_current};
use vfs::timespec::NSEC_PER_SEC;
use vfs::{default_file_ops, default_inode_ops, mk_mode, FileType, InodeRef, SuperBlock, Timespec64};

static COARSE_NS: AtomicU64 = AtomicU64::new(0);
static FINE_NS: AtomicU64 = AtomicU64::new(0);
static UPDATES: AtomicUsize = AtomicUsize::new(0);

fn coarse_clock() -> u64 { COARSE_NS.load(Ordering::Relaxed) }
fn fine_clock() -> u64 { FINE_NS.load(Ordering::Relaxed) }

struct TimeOps;
impl vfs::InodeOps for TimeOps {
    fn update_time(&self, inode: &vfs::Inode, now: Timespec64, flags: u32) -> vfs::KResult<()> {
        UPDATES.fetch_add(1, Ordering::Relaxed);
        vfs::inode::generic_update_time(inode, now, flags)
    }
}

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

#[test]
fn multigrain_write_updates_only_after_tick_or_timestamp_query() {
    let sb = sb_with_gran(1);
    sb.set_mgtime();
    let coarse = 20 * NSEC_PER_SEC as u64 + 10;
    COARSE_NS.store(coarse, Ordering::Relaxed);
    FINE_NS.store(coarse + 500, Ordering::Relaxed);
    UPDATES.store(0, Ordering::Relaxed);
    vfs::inode_times::set_coarse_realtime_provider(coarse_clock);
    vfs::inode_times::set_realtime_provider(fine_clock);
    let t = Timespec64::from_clock_ns(coarse);
    let inode = InodeBuilder::new(2, mk_mode(FileType::Regular, 0o644), Arc::new(TimeOps), default_file_ops())
        .sb(Arc::downgrade(&sb)).times(t, t, t).build();

    vfs::inode_times::file_update_time_on(&inode, Some(&sb));
    assert_eq!(UPDATES.load(Ordering::Relaxed), 0,
        "equal coarse mtime/ctime must bypass the filesystem update hook");

    let dentry = vfs::Dentry::new_root(inode.clone());
    let _ = vfs::getattr::vfs_getattr_mask(&dentry, &inode, &vfs::Idmap::identity(),
        vfs::getattr::STATX_BASIC_STATS, 0).unwrap();
    vfs::inode_times::file_update_time_on(&inode, Some(&sb));
    assert_eq!(UPDATES.load(Ordering::Relaxed), 1,
        "a userspace timestamp query requires one distinct fine stamp");
    assert_eq!(inode.mtime(), Some(Timespec64::from_clock_ns(coarse + 500)));

    vfs::inode_times::file_update_time_on(&inode, Some(&sb));
    assert_eq!(UPDATES.load(Ordering::Relaxed), 1,
        "the fine stamp remains the floor until coarse realtime advances");

    COARSE_NS.store(coarse + NSEC_PER_SEC as u64, Ordering::Relaxed);
    vfs::inode_times::file_update_time_on(&inode, Some(&sb));
    assert_eq!(UPDATES.load(Ordering::Relaxed), 2,
        "a later coarse tick must update mtime and ctime");
}
