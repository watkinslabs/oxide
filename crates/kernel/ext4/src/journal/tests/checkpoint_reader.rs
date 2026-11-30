use super::*;
use alloc::sync::Arc;
use block::{BlockDevice, BlockOp, BlockRequest, MemDisk};
use core::sync::atomic::{AtomicU64, Ordering};

struct Reads {
    disk: Arc<MemDisk<sync::TaskList>>,
    sector: AtomicU64,
    reads: AtomicU64,
}
impl BlockDevice for Reads {
    fn block_size(&self) -> u32 { self.disk.block_size() }
    fn capacity_blocks(&self) -> u64 { self.disk.capacity_blocks() }
    fn flush(&self) -> block::KResult<()> { self.disk.flush() }
    fn submit_sync(&self, request: &mut BlockRequest) -> block::KResult<()> {
        if request.op == BlockOp::Read && request.start_block == self.sector.load(Ordering::Relaxed) {
            self.reads.fetch_add(1, Ordering::Relaxed);
        }
        self.disk.submit_sync(request)
    }
}

#[test]
fn checkpoint_retains_one_journal_view_through_home_write_and_retirement() {
    let image = include_bytes!("../../../tests/mini-j.img");
    let disk = MemDisk::<sync::TaskList>::new(512, image.len() as u64 / 512);
    disk.submit_sync(&mut BlockRequest::new_write(0, image.len() as u32 / 512, image.to_vec())).unwrap();
    let counted = Arc::new(Reads { disk: disk.clone(), sector: AtomicU64::new(u64::MAX), reads: AtomicU64::new(0) });
    let mount = Mount::open(counted.clone()).unwrap();
    let inode = mount.read_inode(mount.sb.journal_inum).unwrap();
    let log = super::super::ExtentLogReader::build(&mount, &inode).unwrap();
    let bs = mount.sb.block_size as usize;
    counted.sector.store(log.map(0).unwrap() * bs as u64 / 512, Ordering::Relaxed);
    let target = 120;
    let payload = alloc::vec![0xa7; bs];
    mount.txn_acquire();
    mount.commit_metadata_deferred(alloc::vec![StagedBlock { target_lba: target, data: payload.clone() }]).unwrap();
    assert_eq!(mount.state.lock().pending_checkpoints.len(), 1);
    let mut home = BlockRequest::new_read(target * bs as u64 / 512, bs as u32 / 512, 512);
    disk.submit_sync(&mut home).unwrap();
    assert_ne!(home.buffer, payload, "journal publication must leave homes for checkpoint");
    counted.reads.store(0, Ordering::Relaxed);
    mount.checkpoint_pending().unwrap();
    mount.txn_release();
    // One header validates recorded ownership; retirement rereads bytes for
    // the clean marker. No intermediate inode-map/header reconstruction.
    assert_eq!(counted.reads.load(Ordering::Relaxed), 2);
    assert!(mount.state.lock().pending_checkpoints.is_empty());
    disk.submit_sync(&mut home).unwrap();
    assert_eq!(home.buffer, payload);
    drop(mount);
    let reopened = Mount::open(disk).unwrap();
    let inode = reopened.read_inode(reopened.sb.journal_inum).unwrap();
    let log = super::super::ExtentLogReader::build(&reopened, &inode).unwrap();
    let bytes = log.read_journal_block(0).unwrap();
    assert!(!super::super::JournalSuperblock::parse(&bytes).unwrap().needs_recovery());
}

#[test]
fn journal_request_moves_payload_and_retains_alignment_and_priority_owner() {
    let image = include_bytes!("../../../tests/mini-j.img");
    let disk = MemDisk::<sync::TaskList>::new(512, image.len() as u64 / 512);
    disk.submit_sync(&mut BlockRequest::new_write(0, image.len() as u32 / 512, image.to_vec())).unwrap();
    let mount = Mount::open(disk).unwrap();
    let bytes = alloc::vec![0xb3; 1024];
    let original = bytes.as_ptr();
    let request = mount.journal_write_request(2048, bytes).unwrap();
    assert_eq!(request.buffer.as_ptr(), original);
    assert_eq!(request.start_block, 4);
    assert_eq!(request.len_blocks, 2);
    assert_eq!(request.ioprio, mount.journal_request_ioprio());
    assert!(matches!(mount.journal_write_request(1, alloc::vec![0; 512]), Err(MountError::BlockIo)));
    assert!(matches!(mount.journal_write_request(0, alloc::vec![0; 513]), Err(MountError::BlockIo)));
    assert!(matches!(mount.journal_write_request(0, Vec::new()), Err(MountError::BlockIo)));
}
