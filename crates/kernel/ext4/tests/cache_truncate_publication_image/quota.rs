//! In-memory quota callback failures exercise VFS accounting, not a quota-file codec.
use super::*;
use core::sync::atomic::{AtomicUsize, Ordering};

struct AcquireFault {
    calls: AtomicUsize,
    fail_at: AtomicUsize,
    fired: AtomicUsize,
    action: std::sync::Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl AcquireFault {
    fn arm(&self, at: usize) {
        self.calls.store(0, Ordering::SeqCst);
        self.fired.store(0, Ordering::SeqCst);
        self.fail_at.store(at, Ordering::SeqCst);
    }
}

impl vfs::DquotOperations for AcquireFault {
    fn as_any(&self) -> &dyn core::any::Any { self }
    fn acquire_dquot(&self, _: &vfs::Dquot) -> vfs::KResult<()> {
        let call = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
        if call == 1 {
            let action = self.action.lock().unwrap().take();
            if let Some(action) = action { action(); }
        }
        if call == self.fail_at.load(Ordering::SeqCst) {
            self.fired.fetch_add(1, Ordering::SeqCst);
            Err(vfs::VfsError::Eio)
        } else { Ok(()) }
    }
}

#[test]
fn quota_acquire_failure_precedes_truncate_mapping_and_cache_publication() {
    for setattr in [false, true] {
        let (fs, sb, inode, ino, disk) = fixture_with_disk();
        sb.sync_fs(true).unwrap();
        let operations = Arc::new(AcquireFault {
            calls: AtomicUsize::new(0), fail_at: AtomicUsize::new(usize::MAX),
            fired: AtomicUsize::new(0), action: std::sync::Mutex::new(None),
        });
        vfs::quota_on(&sb, vfs::QuotaType::Project, vfs::QFMT_SHMEM, operations.clone()).unwrap();
        let dq = sb.s_dquot.dqget(vfs::Kqid::project(0)).unwrap();
        let original = fs.state().mount.read_inode(ino).unwrap();
        dq.charge(vfs::DquotUsage::inode(original.i_blocks * 512, 0)).unwrap();
        let sparse = PG * 5 + 9;
        inode.write(sparse, &[0xA7]).unwrap();
        let mapping = inode.i_mapping().unwrap();
        let reserved = mapping.reserved_bytes();
        assert!(reserved > 0, "sparse buffered write must reserve delayed allocation");
        let usage = dq.usage();
        assert_eq!(usage.reserved_space, reserved);
        let live_size = inode.size();
        let end = PG + 17;

        // First acquire prepares one release owner; the second fails the
        // physical mapping release. Neither failure may follow publication.
        operations.arm(2);
        assert_eq!(resize(&inode, end, setattr), Err(vfs::VfsError::Eio));
        assert_eq!(operations.fired.load(Ordering::SeqCst), 1);
        assert_eq!(inode.size(), live_size);
        let after = fs.state().mount.read_inode(ino).unwrap();
        assert_eq!(after.size, original.size);
        assert_eq!(after.i_block, original.i_block);
        assert_eq!(after.i_blocks, original.i_blocks);
        assert_eq!(mapping.reserved_bytes(), reserved);
        assert_eq!(dq.usage(), usage);
        for (offset, expected) in [(0, 0x11), (PG * 2, 0x11), (sparse, 0xA7)] {
            let mut byte = [0];
            assert_eq!(inode.read(offset, &mut byte).unwrap(), 1);
            assert_eq!(byte, [expected]);
        }

        operations.arm(usize::MAX);
        resize(&inode, end, setattr).expect("retry after quota callback recovers");
        assert_eq!(inode.size(), end);
        assert_eq!(mapping.reserved_bytes(), 0);
        assert_eq!(dq.usage().reserved_space, 0);
        assert!(dq.usage().space < usage.space);
        sb.sync_fs(true).unwrap();
        let reopened = ext4::Mount::open(disk).unwrap();
        let raw = reopened.read_inode(ino).unwrap();
        assert_eq!(raw.size, end);
        let bs = u64::from(reopened.sb.block_size);
        for logical in 0..end.div_ceil(bs) {
            let bytes = reopened.read_file_block(&raw, logical as u32).unwrap();
            let len = (end - logical * bs).min(bs) as usize;
            assert!(bytes[..len].iter().all(|&byte| byte == 0x11));
        }
        sb.s_dquot.dqput(dq);
    }
}

#[test]
fn clean_tail_reclaim_during_quota_preparation_keeps_actual_frame_pinned() {
    let (fs, sb, inode, ino, disk) = fixture_with_disk();
    sb.sync_fs(true).unwrap();
    let operations = Arc::new(AcquireFault {
        calls: AtomicUsize::new(0), fail_at: AtomicUsize::new(usize::MAX),
        fired: AtomicUsize::new(0), action: std::sync::Mutex::new(None),
    });
    vfs::quota_on(&sb, vfs::QuotaType::Project, vfs::QFMT_SHMEM, operations.clone()).unwrap();
    let dq = sb.s_dquot.dqget(vfs::Kqid::project(0)).unwrap();
    let raw = fs.state().mount.read_inode(ino).unwrap();
    dq.charge(vfs::DquotUsage::inode(raw.i_blocks * 512, 0)).unwrap();
    inode.write(PG * 5 + 9, &[0xA7]).unwrap();
    let mapping = inode.i_mapping().unwrap();
    assert!(mapping.reserved_bytes() > 0);
    let frame = mapping.shared_frame(PG).unwrap().expect("warm resident clean tail");
    let pa = frame.pa;
    assert!(frame.map_ref_held);
    // SAFETY: shared_frame transferred one mapping reference, but this test
    // installs no PTE. Release it so only the real cache/preparation owners pin.
    unsafe { pmm::setup::dec_and_maybe_free_frame(pa); }
    assert_eq!(pmm::setup::frame_refcount(pa), 1);
    let action_count = Arc::new(AtomicUsize::new(0));
    let called = action_count.clone();
    // Borrow the allocation only; the outer InodeHold retains its logical
    // reference throughout the callback and the real truncate operation.
    let borrowed = Arc::clone(inode.inode());
    *operations.action.lock().unwrap() = Some(Box::new(move || {
        let mapping = borrowed.i_mapping().unwrap();
        assert_eq!(mapping.try_invalidate_pages(1, 1), 1);
        assert!(!mapping.mincore_page(PG));
        assert_eq!(pmm::setup::frame_refcount(pa), 1,
            "prepared tail must retain the actual frame after cache eviction");
        called.fetch_add(1, Ordering::SeqCst);
    }));
    operations.arm(usize::MAX);
    let end = PG + 17;
    resize(&inode, end, false).unwrap();
    assert_eq!(action_count.load(Ordering::SeqCst), 1);
    assert_eq!(pmm::setup::frame_refcount(pa), 0,
        "completion must release the last prepared-tail reference");
    assert!(!mapping.mincore_page(PG), "completion must not refill evicted tail");
    assert_eq!(mapping.reserved_bytes(), 0);
    let mut prefix = [0; 17];
    assert_eq!(inode.read(PG, &mut prefix).unwrap(), 17);
    assert_eq!(prefix, [0x11; 17]);
    resize(&inode, PG * 3, false).unwrap();
    let mut regrown = alloc::vec![0xFF; (PG * 3 - end) as usize];
    assert_eq!(inode.read(end, &mut regrown).unwrap(), regrown.len());
    assert!(regrown.iter().all(|&byte| byte == 0));
    sb.sync_fs(true).unwrap();
    let reopened = ext4::Mount::open(disk).unwrap();
    let raw = reopened.read_inode(ino).unwrap();
    assert_eq!(raw.size, PG * 3);
    let bs = u64::from(reopened.sb.block_size);
    for logical in 0..raw.size.div_ceil(bs) {
        let bytes = match reopened.read_file_block(&raw, logical as u32) {
            Ok(bytes) => bytes,
            Err(ext4::MountError::NotFound) if logical * bs >= end => alloc::vec![0; bs as usize],
            Err(error) => panic!("reopened read failed: {error:?}"),
        };
        for (index, &byte) in bytes.iter().enumerate() {
            let offset = logical * bs + index as u64;
            if offset >= raw.size { break; }
            assert_eq!(byte, if offset < end { 0x11 } else { 0 });
        }
    }
    sb.s_dquot.dqput(dq);
}
