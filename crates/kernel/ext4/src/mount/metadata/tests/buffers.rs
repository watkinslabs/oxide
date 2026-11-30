use alloc::sync::Arc;
use core::sync::atomic::Ordering;
use crate::mount::{MetadataBuffer, MetadataRead, Mount, MountError};
use super::read::wait_metadata_read;

use alloc::vec;
use block::{BlockDevice, BlockError, BlockOp, BlockRequest, MemDisk};
use core::sync::atomic::{AtomicU64, AtomicU32};
use std::sync::Mutex;
use std::thread;

#[test]
fn metadata_writer_is_reentrant_for_one_transaction_handle() {
    let read = Arc::new(MetadataBuffer::new());
    let first = Arc::clone(&read).write_lock(41);
    let second = Arc::clone(&read).write_lock(41);
    assert_eq!(read.write_owner.load(Ordering::Acquire), 41);
    assert_eq!(read.write_depth.load(Ordering::Acquire), 2);
    drop(second);
    assert_eq!(read.write_owner.load(Ordering::Acquire), 41);
    assert_eq!(read.write_depth.load(Ordering::Acquire), 1);
    drop(first);
    assert_eq!(read.write_owner.load(Ordering::Acquire), 0);
    assert_eq!(read.write_depth.load(Ordering::Acquire), 0);
}

#[test]
fn metadata_writer_wakes_a_different_transaction_handle() {
    let read = Arc::new(MetadataBuffer::new());
    let first = Arc::clone(&read).write_lock(41);
    let waiting = Arc::clone(&read);
    let joined = thread::spawn(move || {
        let _second = Arc::clone(&waiting).write_lock(42);
        waiting.write_owner.load(Ordering::Acquire)
    });
    thread::sleep(std::time::Duration::from_millis(2));
    assert_eq!(read.write_owner.load(Ordering::Acquire), 41);
    drop(first);
    assert_eq!(joined.join().unwrap(), 42);
    assert_eq!(read.write_owner.load(Ordering::Acquire), 0);
}

struct DelayedDisk {
    inner: Arc<MemDisk<sync::TaskList>>,
    target: AtomicU64,
    reads: AtomicU32,
    delay_lock: Mutex<()>,
}

struct FailOnceDisk {
    inner: Arc<MemDisk<sync::TaskList>>,
    target: AtomicU64,
    failed: core::sync::atomic::AtomicBool,
    reads: AtomicU32,
}

struct DelayedFailDisk {
    inner: Arc<MemDisk<sync::TaskList>>,
    target: AtomicU64,
    failed: core::sync::atomic::AtomicBool,
    started: core::sync::atomic::AtomicBool,
    reads: AtomicU32,
}

impl BlockDevice for FailOnceDisk {
    fn block_size(&self) -> u32 { self.inner.block_size() }
    fn capacity_blocks(&self) -> u64 { self.inner.capacity_blocks() }
    fn submit(&self, request: BlockRequest, completion: block::BlockCompletion) {
        if request.op == BlockOp::Read
            && request.start_block == self.target.load(Ordering::Acquire)
        {
            self.reads.fetch_add(1, Ordering::AcqRel);
            if self.failed.swap(false, Ordering::AcqRel) {
                completion(request, Err(BlockError::Eio));
                return;
            }
        }
        self.inner.submit(request, completion);
    }
    fn submit_sync(&self, request: &mut BlockRequest) -> block::KResult<()> {
        self.inner.submit_sync(request)
    }
    fn flush(&self) -> block::KResult<()> { self.inner.flush() }
}

impl BlockDevice for DelayedFailDisk {
    fn block_size(&self) -> u32 { self.inner.block_size() }
    fn capacity_blocks(&self) -> u64 { self.inner.capacity_blocks() }
    fn submit(&self, request: BlockRequest, completion: block::BlockCompletion) {
        if request.op == BlockOp::Read
            && request.start_block == self.target.load(Ordering::Acquire)
        {
            self.reads.fetch_add(1, Ordering::AcqRel);
            self.started.store(true, Ordering::Release);
            thread::sleep(std::time::Duration::from_millis(40));
            if self.failed.swap(false, Ordering::AcqRel) {
                completion(request, Err(BlockError::Eio));
                return;
            }
        }
        self.inner.submit(request, completion);
    }
    fn submit_sync(&self, request: &mut BlockRequest) -> block::KResult<()> {
        self.inner.submit_sync(request)
    }
    fn flush(&self) -> block::KResult<()> { self.inner.flush() }
}

impl BlockDevice for DelayedDisk {
    fn block_size(&self) -> u32 { self.inner.block_size() }
    fn capacity_blocks(&self) -> u64 { self.inner.capacity_blocks() }
    fn submit(&self, request: BlockRequest, completion: block::BlockCompletion) {
        if request.op == BlockOp::Read && request.start_block == self.target.load(Ordering::Acquire) {
            self.reads.fetch_add(1, Ordering::AcqRel);
            let _guard = self.delay_lock.lock().unwrap();
            thread::sleep(std::time::Duration::from_millis(40));
        }
        self.inner.submit(request, completion);
    }
    fn submit_sync(&self, request: &mut BlockRequest) -> block::KResult<()> {
        self.inner.submit_sync(request)
    }
    fn flush(&self) -> block::KResult<()> { self.inner.flush() }
}

#[test]
fn delayed_reader_keeps_its_completion_when_a_new_read_starts() {
    let mut entry = crate::mount::MetadataEntry::default();
    let (first, created) = entry.start_read();
    assert!(created);
    let (waiter, created) = entry.start_read();
    assert!(!created);
    first.complete(1, Err(MountError::BlockIo));
    entry.read = None;
    let (second, created) = entry.start_read();
    assert!(created);
    second.complete(2, Ok(Arc::new(vec![42])));
    assert_eq!(wait_metadata_read(waiter), (1, Err(MountError::BlockIo)));
    assert_eq!(wait_metadata_read(second).0, 2);
}

#[test]
fn metadata_read_publishes_error_after_done() {
    let read = Arc::new(MetadataRead::new());
    read.complete(7, Err(MountError::BlockIo));
    assert!(read.done.load(Ordering::Acquire));
    assert_eq!(read.result.lock().as_ref().cloned(), Some((7, Err(MountError::BlockIo))));
}

#[test]
fn metadata_read_publishes_owned_buffer_after_done() {
    let read = Arc::new(MetadataRead::new());
    let bytes = Arc::new(vec![0x5a; 4096]);
    read.complete(9, Ok(Arc::clone(&bytes)));
    assert!(read.done.load(Ordering::Acquire));
    assert_eq!(read.result.lock().as_ref().unwrap().1.as_ref().unwrap().as_slice(), bytes.as_slice());
}

#[test]
fn duplicate_metadata_completion_preserves_the_first_result() {
    let read = Arc::new(MetadataRead::new());
    let bytes = Arc::new(vec![0x5a; 4096]);
    read.complete(9, Ok(Arc::clone(&bytes)));
    read.complete(10, Err(MountError::BlockIo));
    assert_eq!(read.result.lock().as_ref().cloned(), Some((9, Ok(bytes))));
}

#[test]
fn concurrent_cold_metadata_read_has_one_device_owner() {
    let image = include_bytes!("../../../../tests/mini-j.img");
    let sectors = image.len() as u64 / 512;
    let inner = MemDisk::<sync::TaskList>::new(512, sectors);
    let mut request = BlockRequest::new_write(0, sectors as u32, image.to_vec());
    inner.submit_sync(&mut request).unwrap();
    let disk = Arc::new(DelayedDisk {
        inner,
        target: AtomicU64::new(u64::MAX),
        reads: AtomicU32::new(0),
        delay_lock: Mutex::new(()),
    });
    let mount = Arc::new(Mount::open(Arc::clone(&disk) as Arc<dyn BlockDevice>).unwrap());
    let lba = mount.group_desc(0).unwrap().inode_table as u64;
    mount.state.lock().metadata_cache.clear();
    disk.target.store(lba * u64::from(mount.sb.block_size) / 512, Ordering::Release);
    let a = Arc::clone(&mount);
    let b = Arc::clone(&mount);
    let left = thread::spawn(move || a.read_metadata_block(lba).unwrap());
    thread::sleep(std::time::Duration::from_millis(5));
    let right = thread::spawn(move || b.read_metadata_block(lba).unwrap());
    assert_eq!(left.join().unwrap(), right.join().unwrap());
    assert_eq!(disk.reads.load(Ordering::Acquire), 1);
}

#[test]
fn failed_metadata_owner_is_removed_and_the_next_reader_retries() {
    let image = include_bytes!("../../../../tests/mini-j.img");
    let sectors = image.len() as u64 / 512;
    let inner = MemDisk::<sync::TaskList>::new(512, sectors);
    let mut request = BlockRequest::new_write(0, sectors as u32, image.to_vec());
    inner.submit_sync(&mut request).unwrap();
    let disk = Arc::new(FailOnceDisk {
        inner,
        target: AtomicU64::new(u64::MAX),
        failed: core::sync::atomic::AtomicBool::new(false),
        reads: AtomicU32::new(0),
    });
    let mount = Arc::new(Mount::open(Arc::clone(&disk) as Arc<dyn BlockDevice>).unwrap());
    let lba = mount.group_desc(0).unwrap().inode_table as u64;
    mount.state.lock().metadata_cache.clear();
    disk.target.store(lba * u64::from(mount.sb.block_size) / 512, Ordering::Release);
    disk.failed.store(true, Ordering::Release);

    assert_eq!(mount.read_metadata_block(lba), Err(MountError::BlockIo));
    assert!(mount.state.lock().metadata_buffers.get(&lba).unwrap().read.is_none(),
            "a failed owner must leave the buffer available for retry");
    assert!(mount.read_metadata_block(lba).is_ok(),
            "a later reader must be able to retry after the failed completion");
    assert_eq!(disk.reads.load(Ordering::Acquire), 2);
}

#[test]
fn concurrent_failed_metadata_read_shares_one_error_before_retry() {
    let image = include_bytes!("../../../../tests/mini-j.img");
    let sectors = image.len() as u64 / 512;
    let inner = MemDisk::<sync::TaskList>::new(512, sectors);
    let mut request = BlockRequest::new_write(0, sectors as u32, image.to_vec());
    inner.submit_sync(&mut request).unwrap();
    let disk = Arc::new(DelayedFailDisk {
        inner,
        target: AtomicU64::new(u64::MAX),
        failed: core::sync::atomic::AtomicBool::new(false),
        started: core::sync::atomic::AtomicBool::new(false),
        reads: AtomicU32::new(0),
    });
    let mount = Arc::new(Mount::open(Arc::clone(&disk) as Arc<dyn BlockDevice>).unwrap());
    let lba = mount.group_desc(0).unwrap().inode_table as u64;
    mount.state.lock().metadata_cache.clear();
    disk.target.store(lba * u64::from(mount.sb.block_size) / 512, Ordering::Release);
    disk.failed.store(true, Ordering::Release);

    let a = Arc::clone(&mount);
    let left = thread::spawn(move || a.read_metadata_block(lba));
    while !disk.started.load(Ordering::Acquire) { thread::yield_now(); }
    let b = Arc::clone(&mount);
    let right = thread::spawn(move || b.read_metadata_block(lba));
    assert_eq!(left.join().unwrap(), Err(MountError::BlockIo));
    assert_eq!(right.join().unwrap(), Err(MountError::BlockIo));
    assert_eq!(disk.reads.load(Ordering::Acquire), 1,
               "a waiter must not start a second request before the failed owner publishes");
    assert!(mount.read_metadata_block(lba).is_ok(), "the next reader retries after publication");
    assert_eq!(disk.reads.load(Ordering::Acquire), 2);
}
