// The periodic commit driven end-to-end against a real image: a mount that has
// staged metadata into its running transaction and has not been told to sync
// still reaches the disk, because its `commit=` interval elapsed.

use alloc::sync::Arc;
use alloc::vec::Vec;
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

fn error_history_dev() -> Arc<dyn BlockDevice> {
    let mut image = Vec::from(IMAGE);
    let start = crate::superblock::SUPERBLOCK_OFFSET as usize;
    let end = start + crate::superblock::SUPERBLOCK_LEN;
    let parsed = crate::Superblock::parse(&image[start..end]).unwrap();
    let sb = &mut image[start..end];
    sb[crate::errstat::SB_OFF_ERROR_COUNT..crate::errstat::SB_OFF_ERROR_COUNT + 4]
        .copy_from_slice(&3u32.to_le_bytes());
    sb[crate::errstat::SB_OFF_FIRST_ERROR_TIME..crate::errstat::SB_OFF_FIRST_ERROR_TIME + 4]
        .copy_from_slice(&100u32.to_le_bytes());
    sb[crate::errstat::SB_OFF_LAST_ERROR_TIME..crate::errstat::SB_OFF_LAST_ERROR_TIME + 4]
        .copy_from_slice(&200u32.to_le_bytes());
    sb[crate::errstat::SB_OFF_FIRST_ERROR_ERRCODE] = crate::errstat::code::EIO;
    sb[crate::errstat::SB_OFF_LAST_ERROR_ERRCODE] = crate::errstat::code::EFSBADCRC;
    crate::csum::stamp_superblock_csum(&parsed, sb);
    let cap = (image.len() as u64) / (SECTOR as u64);
    let inner: Arc<MemDisk<TaskList>> = MemDisk::new(SECTOR, cap);
    let mut req = BlockRequest { op: BlockOp::Write, start_block: 0, len_blocks: cap as u32,
        buffer: image, ..Default::default() };
    inner.submit_sync(&mut req).unwrap();
    inner
}

/// A tick timestamp nobody else will reuse, and that always moves forward.
/// The registry is global and these tests run in parallel, so a shared,
/// monotonically increasing clock is what keeps one test's tick from looking
/// like a backwards jump to another's mount.
fn tick_now() -> u64 {
    use core::sync::atomic::{AtomicU64, Ordering};
    static CLOCK: AtomicU64 = AtomicU64::new(1_000_000_000_000);
    CLOCK.fetch_add(due::NS_PER_SEC, Ordering::AcqRel)
}

use crate::commit_timer::test_walk_claim as drives_the_walk;

/// Mounting registers the mount, and the FIRST tick only starts its clock —
/// the age of a transaction nobody has timed yet is not "infinite".
#[test]
fn the_first_tick_starts_the_interval_rather_than_committing() {
    let _walk = drives_the_walk();
    let m = Ext4Mount::open_with_data(fresh_dev(), None, "commit=5").expect("mounts");
    let mount = m.state().mount.clone();
    let now = tick_now();
    tick(now);
    let seen = MOUNTS.lock().iter()
        .find(|r| Weak::as_ptr(&r.mount) == Arc::as_ptr(&mount))
        .map(|r| r.last_ns);
    assert_eq!(seen, Some(Some(now)), "the mount is registered and its clock started");
}

/// The interval a mount NAMED is the interval it gets: a tick one second in
/// leaves a `commit=30` mount alone and a `commit=1` mount due.
#[test]
fn the_named_interval_decides_when_a_mount_is_due() {
    let _walk = drives_the_walk();
    let slow = Ext4Mount::open_with_data(fresh_dev(), None, "commit=30").expect("mounts");
    let fast = Ext4Mount::open_with_data(fresh_dev(), None, "commit=1").expect("mounts");
    assert_eq!(slow.state().opts().behaviour.commit_secs, 30);
    assert_eq!(fast.state().opts().behaviour.commit_secs, 1);

    let base = tick_now();
    tick(base);
    tick(base + due::NS_PER_SEC);

    let g = MOUNTS.lock();
    let last_of = |m: &Arc<crate::Mount>| g.iter()
        .find(|r| Weak::as_ptr(&r.mount) == Arc::as_ptr(m))
        .and_then(|r| r.last_ns);
    assert_eq!(last_of(&slow.state().mount), Some(base),
        "commit=30 is not due one second in");
    assert_eq!(last_of(&fast.state().mount), Some(base + due::NS_PER_SEC),
        "commit=1 is");
}

#[test]
fn existing_error_history_reports_after_five_minutes_and_reschedules_live() {
    let _walk = drives_the_walk();
    let m = Ext4Mount::open(error_history_dev()).expect("mounts");
    let mount = Arc::clone(&m.state().mount);
    assert_eq!(mount.error_record().count, 3);
    assert_eq!(mount.msg_count(), 0);
    let base = tick_now();
    tick(base);
    let initial = MOUNTS.lock().iter()
        .find(|r| Weak::as_ptr(&r.mount) == Arc::as_ptr(&mount)).unwrap()
        .error_report.next_ns;
    assert_eq!(initial, Some(base + INITIAL_ERROR_REPORT_SEC * NS_PER_SEC));
    mount.set_err_report_sec_at(24 * 60 * 60, base).unwrap();
    let unchanged = MOUNTS.lock().iter()
        .find(|r| Weak::as_ptr(&r.mount) == Arc::as_ptr(&mount)).unwrap()
        .error_report.next_ns;
    assert_eq!(unchanged, initial, "storing the current interval does not move the timer");

    mount.set_err_report_sec_at(2, base).unwrap();
    tick(base + 2 * NS_PER_SEC);
    assert_eq!(mount.msg_count(), 1);
    mount.set_err_report_sec_at(0, base + 2 * NS_PER_SEC).unwrap();
    let disabled = MOUNTS.lock().iter()
        .find(|r| Weak::as_ptr(&r.mount) == Arc::as_ptr(&mount)).unwrap()
        .error_report.next_ns;
    assert_eq!(disabled, None);
}

#[test]
fn first_runtime_error_arms_the_live_report_owner() {
    let _walk = drives_the_walk();
    let m = Ext4Mount::open(fresh_dev()).expect("mounts");
    let mount = Arc::clone(&m.state().mount);
    let before = MOUNTS.lock().iter()
        .find(|r| Weak::as_ptr(&r.mount) == Arc::as_ptr(&mount)).unwrap()
        .error_report.next_ns;
    assert_eq!(before, None);
    mount.record_error(&crate::MountError::BadBlock);
    let after = MOUNTS.lock().iter()
        .find(|r| Weak::as_ptr(&r.mount) == Arc::as_ptr(&mount)).unwrap()
        .error_report.next_ns;
    assert!(after.is_some());
}

/// A dropped mount does not keep its registration — the timer holds a weak
/// reference, and the walk that finds a dead one prunes it.
#[test]
fn an_unmounted_filesystem_leaves_no_registration_behind() {
    let _walk = drives_the_walk();
    let mount = {
        let m = Ext4Mount::open_with_data(fresh_dev(), None, "commit=5").expect("mounts");
        Arc::downgrade(&m.state().mount)
    };
    tick(tick_now());
    assert!(!MOUNTS.lock().iter().any(|r| Weak::as_ptr(&r.mount) == Weak::as_ptr(&mount)),
        "the registration went with the mount");
}


/// The periodic walk is what DRIVES lazy inode-table initialisation: a mount
/// that named the option gets a group done without anybody asking.
#[test]
fn the_periodic_walk_initialises_an_inode_table() {
    let _walk = drives_the_walk();
    let m = Ext4Mount::open_with_data(fresh_dev(), None, "init_itable=10").expect("mounts");
    let mount = m.state().mount.clone();
    let (off, len) = crate::itable_init::tests::dirty_the_table(&mount, 0);

    run_itable_init(tick_now());
    let after = crate::mount::read_byte_range_pub(&*mount.dev, off, len).unwrap();
    assert!(after.iter().all(|b| *b == 0), "the walk zeroed the never-used table");
}

/// `noinit_itable` is honoured by the walk, not merely stored: the same image
/// under the same tick is left exactly as it was.
#[test]
fn the_periodic_walk_leaves_a_mount_that_refused_the_job_alone() {
    let _walk = drives_the_walk();
    let m = Ext4Mount::open_with_data(fresh_dev(), None, "noinit_itable").expect("mounts");
    let mount = m.state().mount.clone();
    let (off, len) = crate::itable_init::tests::dirty_the_table(&mount, 0);

    run_itable_init(tick_now());
    let after = crate::mount::read_byte_range_pub(&*mount.dev, off, len).unwrap();
    assert!(after.iter().any(|b| *b != 0), "a mount that refused the job was initialised anyway");
}

/// A mount pauses between groups by the multiple its option names, so the job
/// never becomes a device-wide stall. Linux prices that pause from the actual
/// group-zeroing duration, not from the cadence of the periodic worker.
#[test]
fn a_mount_waits_out_the_pause_its_option_earned() {
    let _walk = drives_the_walk();
    const MULT: u64 = 10;
    let m = Ext4Mount::open_with_data(fresh_dev(), None, "init_itable=10").expect("mounts");
    let mount = m.state().mount.clone();
    crate::itable_init::tests::dirty_the_table(&mount, 0);
    let tick = tick_now();
    let started = tick + 100;
    let finished = started + 1_000;
    let mut samples = [started, finished].into_iter();

    run_itable_init_measured(tick, || samples.next().expect("one start and one finish sample"));
    let g = MOUNTS.lock();
    let mine = g.iter().find(|r| Weak::as_ptr(&r.mount) == Arc::as_ptr(&mount)).expect("registered");
    assert_eq!(mine.itable.last_ns, Some(finished),
        "the pause starts when the group write completes");
    assert_eq!(mine.itable.wait_ns, MULT * (finished - started),
        "a sub-tick write is priced at its measured duration");
}

#[test]
fn unmount_drains_inflight_background_io_and_rejects_queued_work() {
    use std::sync::{mpsc, Barrier};
    use vfs::fs::FileSystem;
    let _walk = drives_the_walk();
    let fs = Ext4Mount::open(fresh_dev()).unwrap();
    let mount = fs.state().mount.clone();
    let ops = fs.super_ops().unwrap();
    let started = Barrier::new(2);
    let release = Barrier::new(2);
    let (done, completed) = mpsc::channel();
    let (off, len) = crate::itable_init::tests::dirty_the_table(&mount, 0);
    std::thread::scope(|threads| {
        threads.spawn(|| while_active(&mount, || {
            started.wait();
            release.wait();
            assert!(mount.init_inode_table(0).unwrap());
        }));
        started.wait();
        threads.spawn(move || { ops.put_super(); done.send(()).unwrap(); });
        // unregister removes the entry before waiting for the running callback.
        while MOUNTS.lock().iter().any(|r| r.mount.as_ptr() == Arc::as_ptr(&mount)) {
            std::thread::yield_now();
        }
        assert!(completed.try_recv().is_err());
        release.wait();
        completed.recv().unwrap();
    });
    assert!(crate::mount::read_byte_range_pub(&*mount.dev, off, len).unwrap().iter().all(|b| *b == 0));
    // A callback picked up before unregister still holds a strong Arc.
    while_active(&mount, || panic!("stale callback ran after put_super"));
}
