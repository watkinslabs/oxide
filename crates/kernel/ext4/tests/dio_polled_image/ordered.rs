use super::*;

fn anchor(mount: &ext4::Mount, disk: &PollDisk) -> (u32, u32) {
    let journal = mount.extent_map(mount.sb.journal_inum).unwrap();
    let first = journal.iter().find(|run| run.0 == 0).unwrap().1;
    let sectors = mount.sb.block_size / SECTOR;
    let mut req = BlockRequest::new_read(first * u64::from(sectors), sectors, SECTOR);
    disk.submit_sync(&mut req).unwrap();
    let sb = ext4::jbd2::JournalSuperblock::parse(&req.buffer).unwrap();
    (sb.start, sb.sequence)
}

#[test]
fn polled_conversion_flushes_completed_data_before_commit_with_an_older_anchor() {
    let disk = PollDisk::seed(include_bytes!("../mini-j.img"));
    let (fs, _sb) = mount(disk.clone());
    let m = &fs.state().mount;
    let bs = m.sb.block_size as usize;
    let (file, ino) = preallocated_file(&fs, bs, 3);
    file.f_op().fsync(&file, false).unwrap();
    let old = anchor(m, &disk);
    assert_ne!(old.0, 0, "the previous transaction must still own the recovery anchor");
    let result = Arc::new(Spinlock::<Option<Result<usize, VfsError>>, TaskList>::new(None));
    let slot = result.clone();
    assert!(matches!(file.submit_direct(DirectIo {
        write: true, off: bs as u64, buf: vec![0x73; bs], sync_mode: SyncMode::default(),
        done: Box::new(move |_, res, _| *slot.lock() = Some(res)),
    }), DirectSubmit::Queued));
    let before_poll = disk.flush_count();
    assert_eq!(file.iopoll(), Some(1));
    assert_eq!(*result.lock(), Some(Ok(bs)));
    file.f_op().fsync(&file, false).unwrap();
    assert_eq!(anchor(m, &disk), old);
    assert!(disk.flushes_at_commit.load(Ordering::Acquire) > before_poll,
        "completed data must be flushed before the conversion commit reaches the device");
    let inode = m.read_inode(ino).unwrap();
    assert_eq!(m.read_file_block(&inode, 1).unwrap(), vec![0x73; bs]);
}

#[test]
fn unrelated_commit_completes_while_unwritten_dio_awaits_device_poll() {
    let disk = PollDisk::seed(include_bytes!("../mini-j.img"));
    let (fs, _sb) = mount(disk);
    let m = &fs.state().mount;
    let bs = m.sb.block_size as usize;
    let (file, ino) = preallocated_file(&fs, bs, 3);
    let result = Arc::new(Spinlock::<Option<Result<usize, VfsError>>, TaskList>::new(None));
    let completed = result.clone();
    assert!(matches!(file.submit_direct(DirectIo {
        write: true, off: bs as u64, buf: vec![0x93; bs], sync_mode: SyncMode::default(),
        done: Box::new(move |_, res, _| *completed.lock() = Some(res)),
    }), DirectSubmit::Queued));
    let sibling = seeded_file(&fs, bs);
    sibling.f_op().fsync(&sibling, false).unwrap();
    assert!(result.lock().is_none());
    assert_eq!(file.iopoll(), Some(1));
    assert_eq!(*result.lock(), Some(Ok(bs)));
    file.f_op().fsync(&file, false).unwrap();
    assert_eq!(m.read_file_block(&m.read_inode(ino).unwrap(), 1).unwrap(), vec![0x93; bs]);
}

#[test]
fn range_drain_under_credit_and_quota_pressure() {
    for insert in [true, false] { check_range_drain(insert); }
}

fn check_range_drain(insert: bool) {
    use std::{sync::mpsc, thread, time::{Duration, Instant}};
    let limit = Duration::from_secs(3);
    let wait = |condition: &dyn Fn() -> bool| {
        let deadline = Instant::now() + limit;
        while !condition() {
            assert!(Instant::now() < deadline, "observable wait state never reached");
            thread::yield_now();
        }
    };
    let disk = PollDisk::seed(include_bytes!("../mini-j.img"));
    let (fs, sb) = mount(disk.clone());
    let m = fs.state().mount.clone();
    let bs = m.sb.block_size as usize;
    let (file, ino) = preallocated_file(&fs, bs, 3);
    let sibling = seeded_file(&fs, bs);
    let original = m.extent_map(ino).unwrap();
    assert!(original.iter().all(|e| e.3));
    // Ask the mounted log for its largest ordinary grant before queuing DIO.
    let mut lo = 0;
    let mut hi = m.sb.blocks_count() as usize;
    while lo < hi {
        let mid = lo + (hi - lo).div_ceil(2);
        match m.run_journaled(ext4::JournalCredits::new(mid, 0), |_| Ok(())) {
            Ok(()) => lo = mid,
            Err(ext4::MountError::NoSpace) => hi = mid - 1,
            other => panic!("unexpected admission result {other:?}"),
        }
    }
    let grant = ext4::JournalCredits::new(lo, 0);
    let (io_tx, io_rx) = mpsc::channel();
    assert!(matches!(file.submit_direct(DirectIo {
        write: true, off: bs as u64, buf: vec![0x6d; bs], sync_mode: SyncMode::default(),
        done: Box::new(move |_, result, _| io_tx.send(result).unwrap()),
    }), DirectSubmit::Queued));
    let (range_tx, range_rx) = mpsc::channel();
    let inode = file.inode().clone();
    let range_worker = thread::spawn(move || {
        let operation = if insert { vfs::uapi::FALLOC_FL_INSERT_RANGE } else { vfs::uapi::FALLOC_FL_ALLOCATE_RANGE };
        let offset = if insert { 0 } else { 3 * bs as u64 };
        range_tx.send(inode.fallocate(operation, offset, bs as u64)).unwrap();
    });
    wait(&|| fs.state().draining_dio_for_tests(file.inode()));
    let (sealing, active, reserved) = m.journal_activity_for_tests();
    assert!(!sealing && !active && reserved != 0, "range drain owns no active handle, DIO owns reserve");
    let (release, held) = mpsc::channel();
    let (ready, admitted) = mpsc::channel();
    let (owner_tx, owner_rx) = mpsc::channel();
    let owner_mount = m.clone();
    let sibling_ino = sibling.inode().ino() as u32;
    let owner = thread::spawn(move || {
        owner_tx.send(owner_mount.run_journaled(grant, |mount| {
            mount.touch_inode_ctime(sibling_ino, vfs::Timespec64::from_clock_ns(1_800_000_000_000_000_000))?;
            ready.send(()).unwrap();
            held.recv_timeout(limit).unwrap();
            Ok(())
        })).unwrap();
    });
    admitted.recv_timeout(limit).unwrap();
    let (pressure_tx, pressure_rx) = mpsc::channel();
    let other_mount = m.clone();
    let pressure = thread::spawn(move || {
        pressure_tx.send(other_mount.run_journaled(grant, |_| Ok(()))).unwrap();
    });
    wait(&|| m.journal_activity_for_tests().0);
    let (fsync_tx, fsync_rx) = mpsc::channel();
    let syncer = thread::spawn(move || fsync_tx.send(sibling.f_op().fsync(&sibling, false)).unwrap());
    release.send(()).unwrap();
    assert_eq!(owner_rx.recv_timeout(limit).unwrap(), Ok(()));
    assert_eq!(pressure_rx.recv_timeout(limit).unwrap(), Ok(()));
    assert_eq!(fsync_rx.recv_timeout(limit).unwrap(), Ok(()));
    assert!(io_rx.try_recv().is_err() && range_rx.try_recv().is_err());
    let (writer_tx, writer_rx) = mpsc::channel();
    let (allow_tx, allow_rx) = mpsc::channel();
    let quota_mount = m.clone();
    let quota = thread::spawn(move || quota_mount.with_quota_activation_writer_for_tests(|| {
        writer_tx.send(()).unwrap();
        allow_rx.recv_timeout(limit).unwrap();
    }));
    writer_rx.recv_timeout(limit).expect("waiting range must leave quota writer free to acquire");
    let poll_file = file.clone();
    let (poll_tx, poll_rx) = mpsc::channel();
    let poll = thread::spawn(move || poll_tx.send(poll_file.iopoll()).unwrap());
    wait(&|| fs.state().mapping_excluded_for_tests(file.inode()));
    assert!(!m.journal_activity_for_tests().1, "end-I/O cannot hold a live handle while waiting for quota");
    assert!(io_rx.try_recv().is_err() && range_rx.try_recv().is_err());
    allow_tx.send(()).unwrap();
    assert_eq!(poll_rx.recv_timeout(limit).unwrap(), Some(1));
    assert_eq!(io_rx.recv_timeout(limit).unwrap(), Ok(bs));
    assert_eq!(range_rx.recv_timeout(limit).unwrap(), Ok(()));
    for worker in [range_worker, owner, pressure, syncer, quota, poll] { worker.join().unwrap(); }
    sb.sync_fs(true).unwrap();
    let reader = ext4::Mount::open(disk).unwrap();
    let raw = reader.read_inode(ino).unwrap();
    assert_eq!(raw.size, 4 * bs as u64);
    assert_eq!(reader.read_file_block(&raw, 0).unwrap(), vec![0; bs]);
    assert_eq!(reader.read_file_block(&raw, if insert { 2 } else { 1 }).unwrap(), vec![0x6d; bs]);
    if !insert { assert_eq!(reader.read_file_block(&raw, 3).unwrap(), vec![0; bs]); }
    assert_eq!(m.journal_activity_for_tests().2, 0);
}
