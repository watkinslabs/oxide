//! Observe stable initialization at the commit boundary, before later flushes.
use super::*;

struct Watch { offset: usize, len: usize, expected: u8, observed: Option<bool> }
struct InitializationDev { inner: Arc<CountingDev>, watch: Mutex<Option<Watch>> }
impl InitializationDev {
    fn new() -> Arc<Self> { Arc::new(Self { inner: CountingDev::new(IMAGE), watch: Mutex::new(None) }) }
    fn arm(&self, physical: u64, blocks: usize, bs: usize) {
        *self.watch.lock().unwrap() = Some(Watch { offset: physical as usize * bs, len: blocks * bs, expected: 0, observed: None });
    }
}
impl BlockDevice for InitializationDev {
    fn block_size(&self) -> u32 { SECTOR }
    fn capacity_blocks(&self) -> u64 { self.inner.capacity_blocks() }
    fn queue_limits(&self) -> KResult<QueueLimits> { self.inner.queue_limits() }
    fn submit_sync(&self, req: &mut BlockRequest) -> KResult<()> {
        if req.op == BlockOp::Write && ext4::jbd2::BlockHeader::parse(&req.buffer)
            .is_ok_and(|header| header.block_type == ext4::jbd2::BlockType::Commit) {
            if let Some(watch) = self.watch.lock().unwrap().as_mut().filter(|watch| watch.observed.is_none()) {
                let media = self.inner.media.lock().unwrap();
                watch.observed = Some(media.stable[watch.offset..watch.offset + watch.len].iter().all(|&byte| byte == watch.expected));
            }
        }
        self.inner.submit_sync(req)
    }
    fn flush(&self) -> KResult<()> { self.inner.flush() }
}

#[test]
fn direct_initialization_is_stable_before_first_or_later_async_commit() {
    common::boot_hosted_pmm();
    for asynchronous in [false, true] {
        for pending in [false, true] {
            let dev = InitializationDev::new();
            let options = if asynchronous { "data=journal,journal_async_commit" } else { "data=journal" };
            let fs = ext4::rootfs::Ext4Mount::open_with_data(dev.clone(), None, options).unwrap();
            let mount = &fs.state().mount;
            mount.begin_batch();
            let ino = mount.create_file(2, b"initialize", MODE, 0, 0).unwrap();
            let bs = mount.sb.block_size as usize;
            mount.fallocate_inode(ino, 0, (3 * bs) as u64, false).unwrap();
            mount.commit_batch().unwrap();
            let physical = mount.extent_map(ino).unwrap()[0].1;
            let mut seed = BlockRequest::new_write(physical * bs as u64 / u64::from(SECTOR),
                (3 * bs / SECTOR as usize) as u32, vec![0x83; 3 * bs]);
            dev.submit_sync(&mut seed).unwrap();
            dev.flush().unwrap();
            if pending {
                let file = create(&fs, b"/older-anchor");
                file.vfs_fsync(false).unwrap();
                assert_ne!(u32::from_be_bytes(dev.inner.media.lock().unwrap().stable[
                    32 * 1024 + JSB_START..32 * 1024 + JSB_START + 4].try_into().unwrap()), 0,
                    "the older committed transaction remains the recovery anchor");
            }
            dev.arm(physical, 3, bs);
            mount.write_at(ino, bs as u64 + 17, &[0x71]).unwrap();
            mount.commit_batch().unwrap();
            assert_eq!(dev.watch.lock().unwrap().as_ref().unwrap().observed, Some(true),
                "physical initialization must be durable before the commit write");
            let reopened = ext4::Mount::open(dev.inner.crash_copy()).unwrap();
            let inode = reopened.read_inode(ino).unwrap();
            for logical in 0..3 {
                for (offset, byte) in reopened.read_file_block(&inode, logical).unwrap().into_iter().enumerate() {
                    assert_eq!(byte, if logical == 1 && offset == 17 { 0x71 } else { 0 });
                }
            }
        }
    }
}

#[test]
fn failed_initialization_fence_prevents_commit_and_replayable_written_mapping() {
    common::boot_hosted_pmm();
    let dev = InitializationDev::new();
    let fs = ext4::rootfs::Ext4Mount::open_with_data(dev.clone(), None, "data=journal").unwrap();
    let mount = &fs.state().mount;
    mount.begin_batch();
    let ino = mount.create_file(2, b"failed-init", MODE, 0, 0).unwrap();
    let bs = mount.sb.block_size as usize;
    mount.fallocate_inode(ino, 0, (3 * bs) as u64, false).unwrap();
    mount.commit_batch().unwrap();
    let physical = mount.extent_map(ino).unwrap()[0].1;
    dev.arm(physical, 3, bs);
    mount.write_at(ino, bs as u64 + 17, &[0x71]).unwrap();
    let commits = dev.inner.media.lock().unwrap().commits;
    dev.inner.fail_flush.store(true, Ordering::Release);
    assert_eq!(mount.commit_batch(), Err(ext4::MountError::BlockIo));
    assert_eq!(dev.inner.media.lock().unwrap().commits, commits, "failed initialization fence precedes every commit write");
    assert_eq!(dev.watch.lock().unwrap().as_ref().unwrap().observed, None);
    assert_eq!(mount.write_at(ino, 0, &[0x72]), Err(ext4::MountError::JournalAborted));
    let reopened = ext4::Mount::open(dev.inner.crash_copy()).unwrap();
    assert!(reopened.extent_map(ino).unwrap().iter().all(|run| run.3));
    let inode = reopened.read_inode(ino).unwrap();
    for logical in 0..3 { assert!(reopened.read_file_block(&inode, logical).unwrap().iter().all(|&byte| byte == 0)); }
}

#[test]
fn retained_checkpoint_data_cannot_overwrite_reinitialized_extent() {
    let dev = CountingDev::new(IMAGE);
    common::boot_hosted_pmm();
    let fs = ext4::rootfs::Ext4Mount::open_with_data(dev.clone(), None, "data=journal").unwrap();
    let mount = &fs.state().mount;
    mount.begin_batch();
    let file = create(&fs, b"/checkpoint-alias");
    let ino = file.inode().ino() as u32;
    let bs = mount.sb.block_size as usize;
    mount.write_at(ino, 0, &vec![0x9a; 3 * bs]).unwrap();
    mount.commit_batch().unwrap();
    let physical = mount.extent_map(ino).unwrap()[0].1;
    mount.write_at(ino, 0, &vec![0x81; 3 * bs]).unwrap();
    file.vfs_fsync(false).unwrap();
    assert_ne!(u32::from_be_bytes(dev.media.lock().unwrap().stable[
        32 * 1024 + JSB_START..32 * 1024 + JSB_START + 4].try_into().unwrap()), 0);
    mount.zero_range_inode(ino, 0, (3 * bs) as u64, false, false).unwrap();
    mount.write_at(ino, bs as u64 + 17, &[0x71]).unwrap();
    assert!(dev.media.lock().unwrap().cache[physical as usize * bs..(physical as usize + 3) * bs]
        .iter().all(|&byte| byte == 0x9a), "checkpoint aliases use redo rather than direct home initialization");
    mount.commit_batch().unwrap();
    let reopened = ext4::Mount::open(dev.crash_copy()).unwrap();
    let inode = reopened.read_inode(ino).unwrap();
    for logical in 0..3 {
        for (offset, byte) in reopened.read_file_block(&inode, logical).unwrap().into_iter().enumerate() {
            assert_eq!(byte, if logical == 1 && offset == 17 { 0x71 } else { 0 });
        }
    }
}

#[test]
fn file_sync_orders_already_submitted_other_inode_data_in_the_same_transaction() {
    common::boot_hosted_pmm();
    for older_anchor in [false, true] {
        let dev = InitializationDev::new();
        let fs = ext4::rootfs::Ext4Mount::open_with_data(dev.clone(), None, "data=ordered").unwrap();
        let mount = &fs.state().mount;
        mount.begin_batch();
        if older_anchor { create(&fs, b"/older").vfs_fsync(false).unwrap(); }
        let a = create(&fs, b"/trigger");
        let b = create(&fs, b"/submitted");
        let ino = b.inode().ino() as u32;
        let bs = mount.sb.block_size as usize;
        // This producer has already allocated and submitted data, unlike
        // unrelated future delalloc pages. Its mapping belongs to this TID.
        mount.write_at(ino, 0, &vec![0x42; bs]).unwrap();
        let physical = mount.extent_map(ino).unwrap()[0].1;
        dev.arm(physical, 1, bs);
        dev.watch.lock().unwrap().as_mut().unwrap().expected = 0x42;
        a.vfs_fsync(false).unwrap();
        assert_eq!(dev.watch.lock().unwrap().as_ref().unwrap().observed, Some(true),
            "the committed transaction orders all already-submitted data, not only the syncing inode");
        let recovered = ext4::Mount::open(dev.inner.crash_copy()).unwrap();
        let raw = recovered.read_inode(ino).unwrap();
        assert!(recovered.read_file_block(&raw, 0).unwrap().iter().all(|&byte| byte == 0x42));
    }
}
