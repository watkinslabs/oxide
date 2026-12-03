// Publishing and withdrawal, driven against a real mount.
//
// The global hooks these tests install are process-wide and other tests in
// this crate mount filesystems of their own concurrently, so every assertion
// below is about ONE named mount rather than about a count of calls.

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

use block::{BlockDevice, BlockOp, BlockRequest, MemDisk};
use sync::TaskList;

use super::*;
use crate::rootfs::Ext4Mount;

const IMAGE: &[u8] = include_bytes!("../../tests/mini-j.img");
const SECTOR: u32 = 512;

fn fresh_dev() -> Arc<dyn BlockDevice> {
    let cap = (IMAGE.len() as u64) / (SECTOR as u64);
    let inner: Arc<MemDisk<TaskList>> = MemDisk::new(SECTOR, cap);
    let mut req = BlockRequest {
        op: BlockOp::Write, start_block: 0, len_blocks: cap as u32,
        buffer: Vec::from(IMAGE), ..Default::default()
    };
    inner.submit_sync(&mut req).unwrap();
    inner
}

/// The one mount the publisher below is watching for.
static WATCHED: AtomicUsize = AtomicUsize::new(0);
static SEEN: AtomicU32 = AtomicU32::new(0);
static WITHDRAWN: AtomicU32 = AtomicU32::new(0);

fn watch_publish(st: &Arc<RootfsState>) {
    if Arc::as_ptr(st) as usize == WATCHED.load(Ordering::Relaxed) {
        SEEN.fetch_add(1, Ordering::Relaxed);
    }
}

fn watch_withdraw(dev: &str) {
    if dev == "a-name-no-disk-has" { WITHDRAWN.fetch_add(1, Ordering::Relaxed); }
}

/// One test, three assertions, because the hooks are process-wide: installing
/// a publisher is a one-way step for the whole test binary, so the
/// before-install case cannot be a separate test that might run second.
///
/// Before install: the root filesystem is mounted while the machine is coming
/// up, and the registrations that install the publisher run afterwards. A
/// build that only published mounts arriving later would leave the one
/// filesystem every system has with no reports at all.
///
/// After install: a mount is published as it comes up rather than waiting for
/// something to drain it.
///
/// And unmount withdraws what mount published, or a directory reporting on a
/// volume nobody can reach outlives it.
#[test]
fn mounts_are_published_whichever_side_of_the_install_they_arrive_on() {
    let early = Ext4Mount::open_with_data(fresh_dev(), None, "").expect("mounts");
    let early_st = early.state().clone();
    // `open` already announced it; with no publisher installed, that
    // announcement is the remembered one.
    WATCHED.store(Arc::as_ptr(&early_st) as usize, Ordering::Relaxed);
    SEEN.store(0, Ordering::Relaxed);
    set_publisher(watch_publish);
    assert_eq!(SEEN.load(Ordering::Relaxed), 1, "the remembered mount was published");

    let late = Ext4Mount::open_with_data(fresh_dev(), None, "").expect("mounts");
    let late_st = late.state().clone();
    WATCHED.store(Arc::as_ptr(&late_st) as usize, Ordering::Relaxed);
    SEEN.store(0, Ordering::Relaxed);
    note_mounted(&late_st);
    assert_eq!(SEEN.load(Ordering::Relaxed), 1, "a later mount publishes at once");

    set_withdraw(watch_withdraw);
    WITHDRAWN.store(0, Ordering::Relaxed);
    run_withdraw("a-name-no-disk-has");
    run_withdraw("some-other-name");
    assert_eq!(WITHDRAWN.load(Ordering::Relaxed), 1, "one mount's name, not another's");
}

/// A mount on a registered disk publishes under that disk's name — the same
/// name this kernel already answers when a program asks which sysfs directory
/// describes its filesystem. A different name here would make that answer a
/// path that does not exist.
#[test]
fn a_registered_mount_publishes_under_its_disks_name() {
    let (st, name) = registered_mount("vdsurf1");
    assert_eq!(crate::sysfs::mount_dir(&st).as_deref(), Some(name.as_str()));
    let names: Vec<&'static str> = crate::sysfs::mount_attrs(&st).iter().map(|a| a.name).collect();
    for expected in ["delayed_allocation_blocks", "session_write_kbytes", "lifetime_write_kbytes",
                     "sra_exceeded_retry_limit", "journal_task", "inode_readahead_blks",
                     "inode_goal", "mb_stream_req", "mb_group_prealloc", "mb_max_to_scan",
                     "mb_min_to_scan", "mb_order2_req", "mb_max_linear_groups", "mb_stats",
                     "mb_best_avail_max_trim_order", "max_writeback_mb_bump",
                     "mb_prefetch", "mb_prefetch_limit", "last_trim_minblks",
                     "extent_max_zeroout_kb", "reserved_clusters",
                     "trigger_fs_error", "errors_count",
                     "first_error_time", "first_error_ino", "first_error_block",
                     "first_error_errcode", "last_error_time", "last_error_ino",
                     "last_error_block", "last_error_errcode"] {
        assert!(names.contains(&expected), "{expected} is not published");
    }
    for a in crate::sysfs::mount_attrs(&st) {
        assert_eq!(a.dir, name, "every report lives in the mount's own directory");
    }
}

/// The reference's unconditional per-mount array, including modes. Keep this
/// independent of the constructors above: it is the audit oracle that makes
/// an added, removed or accidentally writable file fail.
const LINUX_MOUNT_ATTRS: &[(&str, u16)] = &[
    ("delayed_allocation_blocks", crate::fsattr::RO),
    ("session_write_kbytes", crate::fsattr::RO),
    ("lifetime_write_kbytes", crate::fsattr::RO),
    ("reserved_clusters", crate::fsattr::RW),
    ("sra_exceeded_retry_limit", crate::fsattr::RO),
    ("inode_readahead_blks", crate::fsattr::RW),
    ("inode_goal", crate::fsattr::RW),
    ("mb_stats", crate::fsattr::RW),
    ("mb_max_to_scan", crate::fsattr::RW),
    ("mb_min_to_scan", crate::fsattr::RW),
    ("mb_order2_req", crate::fsattr::RW),
    ("mb_stream_req", crate::fsattr::RW),
    ("mb_group_prealloc", crate::fsattr::RW),
    ("mb_max_linear_groups", crate::fsattr::RW),
    ("max_writeback_mb_bump", crate::fsattr::RO),
    ("extent_max_zeroout_kb", crate::fsattr::RW),
    ("trigger_fs_error", crate::fsattr::WO),
    ("err_ratelimit_interval_ms", crate::fsattr::RW),
    ("err_ratelimit_burst", crate::fsattr::RW),
    ("warning_ratelimit_interval_ms", crate::fsattr::RW),
    ("warning_ratelimit_burst", crate::fsattr::RW),
    ("msg_ratelimit_interval_ms", crate::fsattr::RW),
    ("msg_ratelimit_burst", crate::fsattr::RW),
    ("mb_best_avail_max_trim_order", crate::fsattr::RW),
    ("errors_count", crate::fsattr::RO),
    ("warning_count", crate::fsattr::RO),
    ("msg_count", crate::fsattr::RO),
    ("first_error_ino", crate::fsattr::RO),
    ("last_error_ino", crate::fsattr::RO),
    ("first_error_block", crate::fsattr::RO),
    ("last_error_block", crate::fsattr::RO),
    ("first_error_line", crate::fsattr::RO),
    ("last_error_line", crate::fsattr::RO),
    ("first_error_func", crate::fsattr::RO),
    ("last_error_func", crate::fsattr::RO),
    ("first_error_errcode", crate::fsattr::RO),
    ("last_error_errcode", crate::fsattr::RO),
    ("first_error_time", crate::fsattr::RO),
    ("last_error_time", crate::fsattr::RO),
    ("journal_task", crate::fsattr::RO),
    ("mb_prefetch", crate::fsattr::RW),
    ("mb_prefetch_limit", crate::fsattr::RW),
    ("last_trim_minblks", crate::fsattr::RW),
    ("sb_update_sec", crate::fsattr::RW),
    ("sb_update_kb", crate::fsattr::RW),
    ("err_report_sec", crate::fsattr::RW),
];

/// Oxide records error kind, inode, block and time, but its canonical error
/// event deliberately carries no Rust source coordinate. Publishing zero or
/// an empty string would pretend that an unavailable value had been recorded.
const UNAVAILABLE_SOURCE_COORDINATES: &[&str] = &[
    "first_error_line", "last_error_line", "first_error_func", "last_error_func",
];

#[test]
fn mount_attribute_surface_exactly_accounts_for_linux() {
    let (st, _) = registered_mount("vdsurf22");
    let attrs = crate::sysfs::mount_attrs(&st);
    let mut actual = BTreeMap::new();
    for attr in &attrs {
        assert!(actual.insert(attr.name, attr).is_none(), "duplicate attribute {}", attr.name);
        assert!(LINUX_MOUNT_ATTRS.iter().any(|(name, _)| *name == attr.name),
                "non-Linux mount attribute {}", attr.name);
    }

    for &(name, mode) in LINUX_MOUNT_ATTRS {
        if UNAVAILABLE_SOURCE_COORDINATES.contains(&name) {
            assert!(!actual.contains_key(name), "unrecorded source coordinate {name} is published");
        } else {
            let attr = actual.get(name)
                .unwrap_or_else(|| panic!("Linux attribute {name} is absent"));
            assert_eq!(attr.mode, mode, "wrong mode for {name}");
            assert_eq!(attr.store.is_some(), mode != crate::fsattr::RO,
                       "store callback and mode disagree for {name}");
        }
    }
    assert_eq!(actual.len(), LINUX_MOUNT_ATTRS.len() - UNAVAILABLE_SOURCE_COORDINATES.len());

    let bump = actual["max_writeback_mb_bump"];
    assert_eq!((bump.show)().unwrap(), b"128\n");
    assert!(!actual.contains_key("simulate_fail"),
            "Linux publishes simulate_fail only with CONFIG_EXT4_DEBUG");
}

#[test]
fn allocation_retry_limit_reaches_the_live_report() {
    let (st, _) = registered_mount("vdsurf5");
    let attr = crate::sysfs::mount_attrs(&st).into_iter()
        .find(|a| a.name == "sra_exceeded_retry_limit").expect("published");
    let before = read_u64(&(attr.show)().unwrap());
    for retries in 0..3 { assert!(st.mount.should_retry_allocation(retries)); }
    assert!(!st.mount.should_retry_allocation(3));
    assert_eq!(read_u64(&(attr.show)().unwrap()), before + 1);
}

#[test]
fn inode_goal_reaches_the_live_allocator() {
    let (st, _) = registered_mount("vdsurf6");
    let attr = crate::sysfs::mount_attrs(&st).into_iter()
        .find(|a| a.name == "inode_goal").expect("published");
    let free: Vec<u32> = (st.mount.sb.first_ino..=st.mount.sb.inodes_count)
        .filter(|&ino| !st.mount.inode_allocated(ino).unwrap()).take(2).collect();
    let goal = free[1];
    let value = alloc::format!("{goal}\n");
    assert_eq!((attr.store.as_ref().unwrap())(value.as_bytes()), Ok(value.len()));
    assert_eq!(read_u64(&(attr.show)().unwrap()), u64::from(goal));
    assert_eq!((attr.store.as_ref().unwrap())(b"4294967296\n"), Err(vfs::VfsError::Erange));
    assert_eq!(read_u64(&(attr.show)().unwrap()), u64::from(goal));
    assert_eq!(st.mount.alloc_inode(0).unwrap(), goal);
    assert!(!st.mount.inode_allocated(free[0]).unwrap(), "the earlier free inode was bypassed");
    let ignored = st.mount.sb.inodes_count + 1;
    let value = alloc::format!("{ignored}\n");
    assert_eq!((attr.store.as_ref().unwrap())(value.as_bytes()), Ok(value.len()));
    assert_eq!(st.mount.alloc_inode(0).unwrap(), free[0], "an out-of-range goal is ignored");
}

#[test]
fn extent_zeroout_limit_reaches_the_live_owner() {
    let (st, _) = registered_mount("vdsurf7");
    let attr = crate::sysfs::mount_attrs(&st).into_iter()
        .find(|a| a.name == "extent_max_zeroout_kb").expect("published");
    assert_eq!(read_u64(&(attr.show)().unwrap()), 32);
    assert_eq!((attr.store.as_ref().unwrap())(b"0\n"), Ok(2));
    assert_eq!(st.mount.max_zeroout_blocks(), 0);
    assert_eq!((attr.store.as_ref().unwrap())(b"0x40\n"), Ok(5));
    assert_eq!(st.mount.max_zeroout_blocks(), 64 * 1024 / st.mount.sb.block_size);
    assert_eq!((attr.store.as_ref().unwrap())(b"4294967296\n"), Err(vfs::VfsError::Erange));
    assert_eq!(read_u64(&(attr.show)().unwrap()), 64);
}

#[test]
fn group_prealloc_limit_reaches_the_live_allocator() {
    let (st, _) = registered_mount("vdsurf8");
    let attr = crate::sysfs::mount_attrs(&st).into_iter()
        .find(|a| a.name == "mb_group_prealloc").expect("published");
    assert_eq!(read_u64(&(attr.show)().unwrap()), 512);
    assert_eq!((attr.store.as_ref().unwrap())(b"0x2\n"), Ok(4));
    assert_eq!(st.mount.mb_group_prealloc(), 2);
    assert_eq!((attr.store.as_ref().unwrap())(b"4294967296\n"), Err(vfs::VfsError::Erange));
    let invalid = alloc::format!("{}\n", st.mount.sb.clusters_per_group + 1);
    assert_eq!((attr.store.as_ref().unwrap())(invalid.as_bytes()), Err(vfs::VfsError::Einval));
    assert_eq!(read_u64(&(attr.show)().unwrap()), 2);
}

#[test]
fn stream_request_limit_reaches_the_live_allocator() {
    let (st, _) = registered_mount("vdsurf9");
    let attr = crate::sysfs::mount_attrs(&st).into_iter()
        .find(|a| a.name == "mb_stream_req").expect("published");
    assert_eq!(read_u64(&(attr.show)().unwrap()), 16);
    assert_eq!((attr.store.as_ref().unwrap())(b"0x20\n"), Ok(5));
    assert_eq!(st.mount.mb_stream_req(), 32);
    assert_eq!((attr.store.as_ref().unwrap())(b"4294967296\n"), Err(vfs::VfsError::Erange));
    assert_eq!(read_u64(&(attr.show)().unwrap()), 32);
}

#[test]
fn scan_limits_reach_the_live_allocator() {
    let (st, _) = registered_mount("vdsurf10");
    let attrs = crate::sysfs::mount_attrs(&st);
    let minimum = attrs.iter().find(|a| a.name == "mb_min_to_scan").expect("published");
    let maximum = attrs.iter().find(|a| a.name == "mb_max_to_scan").expect("published");
    assert_eq!(read_u64(&(minimum.show)().unwrap()), 10);
    assert_eq!(read_u64(&(maximum.show)().unwrap()), 200);
    assert_eq!((minimum.store.as_ref().unwrap())(b"0\n"), Ok(2));
    assert_eq!((maximum.store.as_ref().unwrap())(b"1\n"), Ok(2));
    let bitmap = [0b1111_0010];
    assert_eq!(st.mount.find_contiguous_run_for_allocation(&bitmap, 4, 2, 0, None), Some(2));
    assert_eq!((maximum.store.as_ref().unwrap())(b"0\n"), Ok(2));
    assert_eq!(st.mount.find_contiguous_run_for_allocation(&bitmap, 4, 2, 0, None), None);
    assert_eq!((maximum.store.as_ref().unwrap())(b"4294967296\n"), Err(vfs::VfsError::Erange));
    assert_eq!(read_u64(&(minimum.show)().unwrap()), 0);
    assert_eq!(read_u64(&(maximum.show)().unwrap()), 0);
}

#[test]
fn order2_limit_reaches_the_live_allocator() {
    let (st, _) = registered_mount("vdsurf11");
    let attr = crate::sysfs::mount_attrs(&st).into_iter()
        .find(|a| a.name == "mb_order2_req").expect("published");
    assert_eq!(read_u64(&(attr.show)().unwrap()), 2);
    {
        let mut state = st.mount.state.lock();
        state.group_free_order_index.entry(1).or_default().insert(0);
    }
    assert_eq!(st.mount.indexed_candidates_for_request(1, 2, 0, false), alloc::vec![0]);
    assert_eq!((attr.store.as_ref().unwrap())(b"3\n"), Ok(2));
    assert!(st.mount.indexed_candidates_for_request(1, 2, 0, false).is_empty());
    assert_eq!((attr.store.as_ref().unwrap())(b"4294967296\n"), Err(vfs::VfsError::Erange));
    assert_eq!(read_u64(&(attr.show)().unwrap()), 3);
}

#[test]
fn best_available_trim_order_reaches_both_indexed_scan_paths() {
    let (st, _) = registered_mount("vdsurf16");
    let attr = crate::sysfs::mount_attrs(&st).into_iter()
        .find(|a| a.name == "mb_best_avail_max_trim_order").expect("published");
    assert_eq!(read_u64(&(attr.show)().unwrap()), 3);
    {
        let mut state = st.mount.state.lock();
        state.group_avg_fragment_index.entry(1).or_default().insert(0);
    }
    assert_eq!((attr.store.as_ref().unwrap())(b"1\n"), Ok(2));
    assert!(st.mount.indexed_candidates_for_request(1, 16, 0, true).is_empty());
    assert_eq!(st.mount.group_for_request(1, 16, 0, true), None);
    assert_eq!((attr.store.as_ref().unwrap())(b"2\n"), Ok(2));
    assert_eq!(st.mount.indexed_candidates_for_request(1, 16, 0, true), alloc::vec![0]);
    assert_eq!(st.mount.group_for_request(1, 16, 0, true), Some(0));
    assert_eq!((attr.store.as_ref().unwrap())(b"65\n"), Err(vfs::VfsError::Einval));
    assert_eq!((attr.store.as_ref().unwrap())(b"4294967296\n"), Err(vfs::VfsError::Erange));
    assert_eq!(read_u64(&(attr.show)().unwrap()), 2);
}

#[test]
fn linear_group_limit_reaches_the_live_allocator() {
    let (st, _) = registered_mount("vdsurf12");
    let attr = crate::sysfs::mount_attrs(&st).into_iter()
        .find(|a| a.name == "mb_max_linear_groups").expect("published");
    assert_eq!(read_u64(&(attr.show)().unwrap()), 0);
    {
        let mut state = st.mount.state.lock();
        state.group_free_order_index.entry(1).or_default().insert(2);
    }
    assert_eq!(st.mount.optimized_group_order_for_request(4, 2, 0, false),
        alloc::vec![2, 0, 1, 3]);
    assert_eq!((attr.store.as_ref().unwrap())(b"2\n"), Ok(2));
    assert_eq!(st.mount.optimized_group_order_for_request(4, 2, 0, false),
        alloc::vec![0, 1, 2, 3]);
    assert_eq!((attr.store.as_ref().unwrap())(b"4294967296\n"), Err(vfs::VfsError::Erange));
    assert_eq!(read_u64(&(attr.show)().unwrap()), 2);
}

#[test]
fn allocator_stats_control_gates_live_counters() {
    let (st, _) = registered_mount("vdsurf13");
    let attr = crate::sysfs::mount_attrs(&st).into_iter()
        .find(|a| a.name == "mb_stats").expect("published");
    assert_eq!(read_u64(&(attr.show)().unwrap()), 0);
    assert_eq!(st.mount.mb_stats_snapshot(), (0, 0, 0, 0));
    let _ = st.mount.alloc_block(0).unwrap();
    assert_eq!(st.mount.mb_stats_snapshot(), (0, 0, 0, 0));
    assert_eq!((attr.store.as_ref().unwrap())(b"1\n"), Ok(2));
    let _ = st.mount.alloc_block(0).unwrap();
    let (requests, successes, allocated, groups) = st.mount.mb_stats_snapshot();
    assert_eq!((requests, successes), (1, 1));
    assert!(allocated >= 1);
    assert!(groups >= 1);
    assert_eq!((attr.store.as_ref().unwrap())(b"0\n"), Ok(2));
    let before = st.mount.mb_stats_snapshot();
    let _ = st.mount.alloc_block(0).unwrap();
    assert_eq!(st.mount.mb_stats_snapshot(), before);
}

#[test]
fn bitmap_prefetch_controls_bound_the_live_allocator_batch() {
    let (st, _) = registered_mount("vdsurf14");
    let attrs = crate::sysfs::mount_attrs(&st);
    let batch = attrs.iter().find(|a| a.name == "mb_prefetch").expect("published");
    let limit = attrs.iter().find(|a| a.name == "mb_prefetch_limit").expect("published");
    assert_eq!(read_u64(&(batch.show)().unwrap()), 1);
    assert_eq!(read_u64(&(limit.show)().unwrap()), 1);
    assert_eq!((batch.store.as_ref().unwrap())(b"0\n"), Ok(2));
    assert_eq!(st.mount.prefetch_allocator_bitmaps(0).unwrap(), 0);
    assert_eq!((batch.store.as_ref().unwrap())(b"4\n"), Ok(2));
    assert_eq!((limit.store.as_ref().unwrap())(b"0\n"), Ok(2));
    assert_eq!(st.mount.prefetch_allocator_bitmaps(0).unwrap(), 0);
    assert_eq!((limit.store.as_ref().unwrap())(b"1\n"), Ok(2));
    assert_eq!(st.mount.prefetch_allocator_bitmaps(0).unwrap(), 1);
    assert_eq!((limit.store.as_ref().unwrap())(b"4294967296\n"), Err(vfs::VfsError::Erange));
    assert_eq!(read_u64(&(batch.show)().unwrap()), 4);
    assert_eq!(read_u64(&(limit.show)().unwrap()), 1);
}

#[test]
fn trim_threshold_controls_the_live_fitrim_rescan() {
    let (st, _) = registered_mount("vdsurf15");
    let attr = crate::sysfs::mount_attrs(&st).into_iter()
        .find(|a| a.name == "last_trim_minblks").expect("published");
    let bytes = st.mount.trim_free_space(0, u64::MAX, 0).expect("initial trim");
    assert!(bytes != 0);
    assert_eq!(read_u64(&(attr.show)().unwrap()), 0);
    assert_eq!(st.mount.trim_free_space(0, u64::MAX, 0), Ok(0),
        "an equally permissive trim skips groups already covered");
    let freed = st.mount.alloc_block(0).expect("allocate after trim");
    st.mount.free_block(freed).expect("free invalidates trim coverage");
    assert!(st.mount.trim_free_space(0, u64::MAX, 0).expect("new free space rescans") != 0);
    assert_eq!((attr.store.as_ref().unwrap())(b"1\n"), Ok(2));
    assert_eq!(read_u64(&(attr.show)().unwrap()), 1);
    assert!(st.mount.trim_free_space(0, u64::MAX, 0).expect("lower minimum rescans") != 0);
    assert_eq!(read_u64(&(attr.show)().unwrap()), 0,
        "a successful FITRIM records the minimum it actually used");
}

/// Writable reports change the same owners the hot paths read, refuse values
/// outside the reference bounds, and retain the caller's byte count.
#[test]
fn mount_controls_change_live_owners() {
    let (st, _) = registered_mount("vdsurf4");
    let attrs = crate::sysfs::mount_attrs(&st);
    let readahead = attrs.iter().find(|a| a.name == "inode_readahead_blks").expect("published");
    let reserve = attrs.iter().find(|a| a.name == "reserved_clusters").expect("published");

    assert_eq!((readahead.store.as_ref().unwrap())(b"  0x40\n"), Ok(7));
    assert_eq!(st.mount.behaviour().inode_readahead_blks, 64);
    assert_eq!(read_u64(&(readahead.show)().unwrap()), 64);
    assert_eq!((readahead.store.as_ref().unwrap())(b"3\n"), Err(vfs::VfsError::Einval));
    assert_eq!(st.mount.behaviour().inode_readahead_blks, 64);

    assert_eq!((reserve.store.as_ref().unwrap())(b"7\n"), Ok(2));
    assert_eq!(st.mount.metadata_reserve(), 7, "allocator admission reads the sysfs owner");
    assert_eq!(read_u64(&(reserve.show)().unwrap()), 7);
    let clusters = st.mount.sb.blocks_count() / u64::from(st.mount.sb.cluster_ratio);
    let invalid = alloc::format!("{clusters}\n");
    assert_eq!((reserve.store.as_ref().unwrap())(invalid.as_bytes()), Err(vfs::VfsError::Einval));
    assert_eq!((reserve.store.as_ref().unwrap())(b"18446744073709551616\n"),
               Err(vfs::VfsError::Einval));
    assert_eq!(st.mount.metadata_reserve(), 7);
}

/// A mount that is not on a registered disk has no name to publish under, and
/// publishes nothing rather than inventing one.
#[test]
fn an_unregistered_mount_publishes_nothing() {
    let m = Ext4Mount::open_with_data(fresh_dev(), None, "").expect("mounts");
    let st = m.state().clone();
    assert_eq!(crate::sysfs::mount_dir(&st), None);
    assert!(crate::sysfs::mount_attrs(&st).is_empty());
}

/// The session report is the writing done SINCE this mount began, so it must
/// move when the device is written and start from what the mount inherited.
#[test]
fn the_session_report_follows_the_writing_done() {
    let (st, name) = registered_mount("vdsurf2");
    let attrs = crate::sysfs::mount_attrs(&st);
    let session = attrs.iter().find(|a| a.name == "session_write_kbytes").expect("published");
    let lifetime = attrs.iter().find(|a| a.name == "lifetime_write_kbytes").expect("published");
    let before = read_u64(&(session.show)().unwrap());
    let life_before = read_u64(&(lifetime.show)().unwrap());
    assert_eq!(life_before, st.mount.sb.kbytes_written + before);

    // Eight 512-byte sectors through the registered disk: four kilobytes.
    let disk = block::registry::by_name(&name).expect("registered");
    let mut req = BlockRequest {
        op: BlockOp::Write, start_block: 0, len_blocks: 8,
        buffer: alloc::vec![0u8; 8 * SECTOR as usize], ..Default::default()
    };
    disk.dev.submit_sync(&mut req).expect("write");

    let after = read_u64(&(session.show)().unwrap());
    assert_eq!(after, before + 4, "four kilobytes of writing is four kilobytes reported");
    assert_eq!(read_u64(&(lifetime.show)().unwrap()), st.mount.sb.kbytes_written + after,
               "the lifetime report is the volume's own count plus this session's");
}

/// The reports answer from the live record, so an error found after they were
/// published is visible through them. Without the recording call in the one
/// place errors are reported from, every one of these stays at what the
/// superblock carried.
#[test]
fn a_reported_error_reaches_the_reports() {
    let (st, _) = registered_mount("vdsurf3");
    let attrs = crate::sysfs::mount_attrs(&st);
    let count = attrs.iter().find(|a| a.name == "errors_count").expect("published");
    let last_code = attrs.iter().find(|a| a.name == "last_error_errcode").expect("published");
    let first_code = attrs.iter().find(|a| a.name == "first_error_errcode").expect("published");
    let before = read_u64(&(count.show)().unwrap());

    let mapped = crate::rootfs::fserror::report(&st, crate::MountError::BadChecksum);
    assert_eq!(mapped, vfs::VfsError::Eio, "a corruption is still refused to the caller");

    assert_eq!(read_u64(&(count.show)().unwrap()), before + 1);
    assert_eq!(read_u64(&(last_code.show)().unwrap()) as u8, crate::errstat::code::EFSBADCRC);
    assert_eq!(read_u64(&(first_code.show)().unwrap()) as u8, crate::errstat::code::EFSBADCRC,
               "the first event on a clean volume is this one");

    // An answer about a healthy filesystem is not a filesystem error and must
    // not appear in the history a monitoring daemon is watching.
    let _ = crate::rootfs::fserror::report(&st, crate::MountError::NotFound);
    assert_eq!(read_u64(&(count.show)().unwrap()), before + 1, "only real errors are counted");
}

/// A mount over a freshly registered disk, and the name it was registered as.
fn registered_mount(name: &str) -> (Arc<RootfsState>, alloc::string::String) {
    let idx = block::registry::register(name, fresh_dev());
    assert!(idx != 0, "registered");
    let disk = block::registry::by_name(name).expect("registered");
    // The mount must hold the registry's OWN device object: that identity is
    // what ties a mount to its disk, and it is what every real mount path
    // hands over.
    let m = Ext4Mount::open_with_data(disk.dev.clone(), None, "errors=continue").expect("mounts");
    (m.state().clone(), alloc::string::String::from(name))
}

fn read_u64(bytes: &[u8]) -> u64 {
    let s = core::str::from_utf8(bytes).expect("utf8");
    s.trim_end().parse().expect("a decimal line")
}
