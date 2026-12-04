use super::*;
use std::sync::mpsc;
use std::time::Duration;

#[test]
fn swap_activation_waits_for_submitted_direct_write() {
    let disk = PollDisk::from_image();
    let (m, _sb) = mount(disk.clone());
    let bs = m.state().mount.sb.block_size as usize;
    let blocks = hal::PAGE_SIZE_BYTES as usize / bs;
    let (file, _ino) = preallocated_file(&m, bs, blocks);
    let payload = vec![0x42; hal::PAGE_SIZE_BYTES as usize];
    assert_eq!(file.pwrite(&payload, 0), Ok(payload.len()));
    file.inode().i_mapping().unwrap().writeback().unwrap();

    let inode = file.inode().clone();
    let direct = File::new(Arc::clone(&inode), Dentry::new_root(Arc::clone(&inode)),
        OpenFlags::O_RDWR | OpenFlags::O_DIRECT);
    let (io_tx, io_done) = mpsc::channel();
    assert!(matches!(direct.submit_direct(DirectIo {
        write: true, off: 0, buf: vec![0x93; bs], sync_mode: SyncMode::default(),
        done: Box::new(move |_, result, _| io_tx.send(result).unwrap()),
    }), DirectSubmit::Queued));

    let (started_tx, started) = mpsc::channel();
    let (active_tx, active) = mpsc::channel();
    let (release_tx, release) = mpsc::channel();
    let activator = std::thread::spawn(move || {
        started_tx.send(()).unwrap();
        let backing = ext4::rootfs::swapfile_backing(&inode);
        active_tx.send(backing.is_ok()).unwrap();
        release.recv().unwrap();
        drop(backing);
    });
    started.recv().unwrap();
    let early = active.recv_timeout(Duration::from_millis(40));
    let early_blocked = matches!(early, Err(mpsc::RecvTimeoutError::Timeout));
    assert_eq!(disk.poll_completions(), 1);
    assert_eq!(io_done.recv_timeout(Duration::from_secs(2)).unwrap(), Ok(bs));
    let activated = match early {
        Ok(value) => value,
        Err(mpsc::RecvTimeoutError::Timeout) => active.recv_timeout(Duration::from_secs(2)).unwrap(),
        Err(_) => panic!("activation channel failed"),
    };
    release_tx.send(()).unwrap();
    activator.join().unwrap();
    assert!(early_blocked,
        "swap ownership published before the queued direct write completed");
    assert!(activated, "the fully mapped file remains a valid swap backing");
}
