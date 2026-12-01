//! Current metadata survives committed-transaction ownership transitions.
use alloc::{sync::Arc, vec};
use block::{BlockDevice, BlockRequest, MemDisk};
use crate::mount::Mount;

fn fresh_mount() -> Mount {
    let image = include_bytes!("../../../../tests/mini-j.img");
    let disk = MemDisk::<sync::TaskList>::new(512, image.len() as u64 / 512);
    let mut request = BlockRequest::new_write(0, (image.len() / 512) as u32, image.to_vec());
    disk.submit_sync(&mut request).unwrap();
    Mount::open(disk).unwrap()
}

fn committed_root() -> (Mount, u64) {
    let mount = fresh_mount();
    let (mut raw, off) = mount.read_inode_bytes(2).unwrap();
    raw[2..4].copy_from_slice(&313u16.to_le_bytes());
    mount.begin_batch();
    mount.run_journaled(crate::JournalCredits::new(1, 0), |m| m.write_inode_bytes(2, &raw)).unwrap();
    mount.commit_batch_inner().unwrap();
    assert!(!mount.state.lock().pending_checkpoints.is_empty());
    assert_eq!(mount.read_inode(2).unwrap().uid, 313);
    let lba = off / u64::from(mount.sb.block_size);
    (mount, lba)
}

#[test]
fn metadata_lifetime_failed_immediate_stop_never_marks_dirty_images_clean() {
    let mount = fresh_mount();
    let (mut raw, _) = mount.read_inode_bytes(2).unwrap();
    raw[2..4].copy_from_slice(&616u16.to_le_bytes());
    assert_eq!(mount.run_journaled_inner(crate::JournalCredits::new(1, 0), |m| m.write_inode_bytes(2, &raw),
        |_, _| Err(crate::MountError::NoSpace)), Err(crate::MountError::NoSpace));
    assert!(mount.state.lock().pending_checkpoints.is_empty());
    mount.drop_metadata_cache_for_tests();
    assert_eq!(mount.read_inode(2).unwrap().uid, 616,
        "uncommitted images retain their transaction owner after failed stop");
    assert_eq!(mount.run_journaled(crate::JournalCredits::ZERO, |_| Ok(())), Err(crate::MountError::JournalAborted));
}

#[test]
fn metadata_lifetime_mount_transition_preserves_immediate_commit_mode() {
    let mount = fresh_mount();
    mount.mark_state_dirty().unwrap();
    assert!(mount.state.lock().running_buffers.is_none());
    change_owner(&mount, 717);
    assert!(mount.state.lock().running_buffers.is_none());
    mount.drop_metadata_cache_for_tests();
    assert_eq!(mount.read_inode(2).unwrap().uid, 717);
}

#[test]
fn metadata_lifetime_committed_bytes_survive_clean_cache_pressure() {
    let (mount, _) = committed_root();
    let bytes = Arc::new(vec![0; mount.sb.block_size as usize]);
    // Cache admission is tested separately from device geometry. Distinct
    // keys drive the production eviction owner past its actual capacity.
    for lba in 100_000..108_193 {
        super::cache::publish_metadata(&mut mount.state.lock(), lba, bytes.clone());
    }
    assert_eq!(mount.read_inode(2).unwrap().uid, 313,
        "clean eviction must not discard an uncheckpointed current image");
}

#[test]
fn metadata_lifetime_home_prefetch_cannot_replace_committed_bytes() {
    let (mount, lba) = committed_root();
    mount.prefetch_metadata_blocks(lba, 1).unwrap();
    assert_eq!(mount.read_inode(2).unwrap().uid, 313,
        "prefetch reads home, which is older until checkpoint completes");
}

fn change_owner(mount: &Mount, uid: u16) {
    let (mut raw, _) = mount.read_inode_bytes(2).unwrap();
    raw[2..4].copy_from_slice(&uid.to_le_bytes());
    mount.run_journaled(crate::JournalCredits::new(1, 0), |m| m.write_inode_bytes(2, &raw)).unwrap();
}

#[test]
fn metadata_lifetime_older_checkpoint_preserves_newer_running_image() {
    let (mount, _) = committed_root();
    change_owner(&mount, 414);
    mount.checkpoint_pending().unwrap();
    mount.drop_metadata_cache_for_tests();
    assert_eq!(mount.read_inode(2).unwrap().uid, 414);
    mount.commit_batch_inner().unwrap();
    mount.checkpoint_pending().unwrap();
    mount.drop_metadata_cache_for_tests();
    assert_eq!(mount.read_inode(2).unwrap().uid, 414);
}

#[test]
fn metadata_lifetime_detached_checkpoint_queue_keeps_current_pinned() {
    let (mount, _) = committed_root();
    let pending = core::mem::take(&mut mount.state.lock().pending_checkpoints);
    mount.drop_metadata_cache_for_tests();
    assert_eq!(mount.read_inode(2).unwrap().uid, 313);
    mount.state.lock().pending_checkpoints = pending;
    mount.checkpoint_pending().unwrap();
    mount.drop_metadata_cache_for_tests();
    assert_eq!(mount.read_inode(2).unwrap().uid, 313);
}

#[test]
fn metadata_lifetime_multiple_commits_retain_one_current_image() {
    let (mount, lba) = committed_root();
    change_owner(&mount, 515);
    mount.commit_batch_inner().unwrap();
    assert_eq!(mount.state.lock().pending_checkpoints.len(), 2);
    let first = mount.read_metadata_block_shared(lba).unwrap();
    let second = mount.read_metadata_block_shared(lba).unwrap();
    assert!(Arc::ptr_eq(&first, &second), "metadata hits retain the canonical immutable image");
    mount.drop_metadata_cache_for_tests();
    assert_eq!(mount.read_inode(2).unwrap().uid, 515);
    mount.checkpoint_pending().unwrap();
    mount.drop_metadata_cache_for_tests();
    assert_eq!(mount.read_inode(2).unwrap().uid, 515);
}

struct BlockedRead {
    inner: Arc<MemDisk<sync::TaskList>>,
    target: core::sync::atomic::AtomicU64,
    entered: std::sync::Mutex<bool>,
    release: std::sync::Mutex<bool>,
    wake: std::sync::Condvar,
    fail_flush: core::sync::atomic::AtomicBool,
}

impl BlockDevice for BlockedRead {
    fn block_size(&self) -> u32 { self.inner.block_size() }
    fn capacity_blocks(&self) -> u64 { self.inner.capacity_blocks() }
    fn submit_sync(&self, request: &mut BlockRequest) -> block::types::KResult<()> {
        use core::sync::atomic::Ordering;
        if request.op == block::BlockOp::Read
            && self.target.compare_exchange(request.start_block, u64::MAX, Ordering::AcqRel, Ordering::Acquire).is_ok()
        {
            *self.entered.lock().unwrap() = true;
            self.wake.notify_all();
            let release = self.release.lock().unwrap();
            drop(self.wake.wait_while(release, |ready| !*ready).unwrap());
        }
        self.inner.submit_sync(request)
    }
    fn flush(&self) -> block::types::KResult<()> {
        if self.fail_flush.swap(false, core::sync::atomic::Ordering::AcqRel) {
            return Err(block::types::BlockError::Eio);
        }
        self.inner.flush()
    }
}

#[test]
fn metadata_lifetime_cold_owner_and_waiter_retry_after_new_publication() {
    use core::sync::atomic::{AtomicU64, Ordering};
    let image = include_bytes!("../../../../tests/mini-j.img");
    let inner = MemDisk::<sync::TaskList>::new(512, image.len() as u64 / 512);
    inner.submit_sync(&mut BlockRequest::new_write(0, (image.len() / 512) as u32, image.to_vec())).unwrap();
    let disk = Arc::new(BlockedRead { inner, target: AtomicU64::new(u64::MAX),
        entered: std::sync::Mutex::new(false), release: std::sync::Mutex::new(false), wake: std::sync::Condvar::new(),
        fail_flush: core::sync::atomic::AtomicBool::new(false) });
    let mount = Arc::new(Mount::open(disk.clone()).unwrap());
    let lba = mount.group_desc(0).unwrap().inode_table;
    mount.begin_batch();
    mount.drop_metadata_cache_for_tests();
    disk.target.store(lba * u64::from(mount.sb.sectors_per_block()), Ordering::Release);
    let owner_mount = mount.clone();
    let owner = std::thread::spawn(move || owner_mount.read_metadata_block_shared(lba).unwrap());
    let entered = disk.entered.lock().unwrap();
    let (entered, timeout) = disk.wake.wait_timeout_while(entered, std::time::Duration::from_secs(2), |entered| !*entered).unwrap();
    assert!(!timeout.timed_out() && *entered);
    drop(entered);
    let waiter_mount = mount.clone();
    let waiter = std::thread::spawn(move || waiter_mount.read_metadata_block_shared(lba).unwrap());
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    loop {
        let admitted = mount.state.lock().metadata_buffers.get(&lba)
            .and_then(|entry| entry.read.as_ref()).is_some_and(|read| Arc::strong_count(read) >= 3);
        if admitted { break; }
        assert!(std::time::Instant::now() < deadline, "waiter did not retain the active read");
        std::thread::yield_now();
    }
    let replacement = vec![0x61; mount.sb.block_size as usize];
    mount.run_journaled(crate::JournalCredits::new(1, 0), |m| m.metadata_write(lba * u64::from(m.sb.block_size), &replacement)).unwrap();
    *disk.release.lock().unwrap() = true;
    disk.wake.notify_all();
    let a = owner.join().unwrap();
    let b = waiter.join().unwrap();
    assert_eq!(a.as_slice(), replacement);
    assert!(Arc::ptr_eq(&a, &b), "both readers retry the same current image");
}

#[test]
fn metadata_lifetime_failed_checkpoint_flush_preserves_pins_for_retry() {
    use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    let image = include_bytes!("../../../../tests/mini-j.img");
    let inner = MemDisk::<sync::TaskList>::new(512, image.len() as u64 / 512);
    inner.submit_sync(&mut BlockRequest::new_write(0, (image.len() / 512) as u32, image.to_vec())).unwrap();
    let disk = Arc::new(BlockedRead { inner, target: AtomicU64::new(u64::MAX),
        entered: std::sync::Mutex::new(false), release: std::sync::Mutex::new(false), wake: std::sync::Condvar::new(),
        fail_flush: AtomicBool::new(false) });
    let mount = Mount::open(disk.clone()).unwrap();
    mount.begin_batch();
    change_owner(&mount, 818);
    mount.commit_batch_inner().unwrap();
    disk.fail_flush.store(true, Ordering::Release);
    assert_eq!(mount.checkpoint_pending(), Err(crate::MountError::BlockIo));
    assert!(!mount.state.lock().pending_checkpoints.is_empty());
    mount.drop_metadata_cache_for_tests();
    assert_eq!(mount.read_inode(2).unwrap().uid, 818);
    mount.checkpoint_pending().unwrap();
    assert!(mount.state.lock().pending_checkpoints.is_empty());
    mount.drop_metadata_cache_for_tests();
    assert_eq!(mount.read_inode(2).unwrap().uid, 818);
}
