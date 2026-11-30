//! Freed ranges cannot be reused or discarded before their transaction commits.
extern crate alloc;
mod common;

use std::sync::{Arc, Mutex};
use block::{BlockDevice, BlockOp, BlockRequest};
use common::crash::{CrashDisk, CrashPoint};

struct ObservedDisk { inner: Arc<CrashDisk>, events: Mutex<Vec<char>> }
impl BlockDevice for ObservedDisk {
    fn block_size(&self) -> u32 { self.inner.block_size() }
    fn capacity_blocks(&self) -> u64 { self.inner.capacity_blocks() }
    fn supports_discard(&self) -> bool { true }
    fn queue_limits(&self) -> block::types::KResult<block::QueueLimits> {
        Ok(self.inner.queue_limits()?.with_features(block::QueueFeatures::WRITE_CACHE))
    }
    fn submit_sync(&self, request: &mut BlockRequest) -> block::types::KResult<()> {
        if request.op == BlockOp::Discard {
            self.events.lock().unwrap().push('D');
            let mut zero = BlockRequest::new_write(request.start_block, request.len_blocks,
                vec![0; request.len_blocks as usize * self.block_size() as usize]);
            self.inner.submit_sync(&mut zero)
        } else { self.inner.submit_sync(request) }
    }
    fn flush(&self) -> block::types::KResult<()> {
        self.inner.flush()?;
        self.events.lock().unwrap().push('F');
        Ok(())
    }
}

fn mount(image: &[u8]) -> (Arc<ObservedDisk>, Arc<ext4::rootfs::Ext4Mount>) {
    common::boot_hosted_pmm();
    let disk = Arc::new(ObservedDisk { inner: CrashDisk::new(image, 512), events: Mutex::new(Vec::new()) });
    let fs = ext4::rootfs::Ext4Mount::open_with_data(disk.clone(), None, "discard").unwrap();
    (disk, fs)
}

#[test]
fn batch_free_excludes_reuse_and_discards_only_after_durable_commit() {
    for image in [include_bytes!("mini.img").as_slice(), include_bytes!("mini-j.img").as_slice()] {
        let (disk, fs) = mount(image);
        let m = &fs.state().mount;
        let old = m.alloc_block(0).unwrap();
        m.commit_batch().unwrap();
        disk.events.lock().unwrap().clear();
        m.begin_batch();
        m.free_block(old).unwrap();
        assert!(!disk.events.lock().unwrap().contains(&'D'));
        let other = m.alloc_block(0).unwrap();
        assert_ne!(other, old, "uncommitted free must remain excluded from bitmap scans");
        m.commit_batch().unwrap();
        let events = disk.events.lock().unwrap().clone();
        let discard = events.iter().position(|event| *event == 'D').unwrap();
        assert!(events[..discard].contains(&'F'), "discard preceded durability: {events:?}");
        assert_eq!(m.alloc_block(0).unwrap(), old, "committed free becomes reusable");
    }
}

#[test]
fn rejected_journal_commit_preserves_old_data_without_discard() {
    let (disk, fs) = mount(include_bytes!("mini-j.img"));
    let m = &fs.state().mount;
    let ino = m.create_file(2, b"durable", 0o600, 0, 0).unwrap();
    m.write_at(ino, 0, &[0x77]).unwrap();
    m.commit_batch().unwrap();
    disk.events.lock().unwrap().clear();
    m.begin_batch();
    m.truncate_inode(ino, 0).unwrap();
    let journal = m.extent_map(m.sb.journal_inum).unwrap();
    let physical = journal.iter().find(|entry| entry.0 == 0).unwrap().1;
    disk.inner.arm(physical * u64::from(m.sb.block_size) / 512, CrashPoint::ErrorAtCommit);
    assert!(m.commit_batch().is_err());
    assert!(!disk.events.lock().unwrap().contains(&'D'));
    let recovered = ext4::Mount::open(CrashDisk::new(&disk.inner.snapshot(), 512)).unwrap();
    let raw = recovered.read_inode(ino).unwrap();
    assert_eq!(raw.size, 1);
    assert_eq!(recovered.read_file_block(&raw, 0).unwrap()[0], 0x77);
}
