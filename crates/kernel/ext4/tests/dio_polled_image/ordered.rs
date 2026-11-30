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
