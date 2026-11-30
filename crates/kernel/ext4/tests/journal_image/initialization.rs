//! Physical initialization must not turn one conversion into an oversized log.
use super::*;
use ext4::Mount;

#[test]
fn journalled_large_unwritten_split_fallback_preserves_bounded_log_progress() {
    let image = super::fast_commit::fixture();
    let backing = CrashDisk::new(&image, SECTOR);
    let disk: Arc<dyn BlockDevice> = backing.clone();
    common::boot_hosted_pmm();
    let filesystem = ext4::rootfs::Ext4Mount::open_with_data(disk.clone(), None, "data=journal").unwrap();
    let mount = &filesystem.state().mount;
    let bs = u64::from(mount.sb.block_size);
    let ino = mount.create_file(2, b"initialize", 0o600, 0, 0).unwrap();
    // A real four-record root: converting its middle block needs a split.
    // The first extent exceeds this fixture's complete journal capacity.
    mount.fallocate_inode(ino, 0, 1200 * bs, false).unwrap();
    for logical in [2000, 3000, 4000] {
        mount.fallocate_inode(ino, logical * bs, bs, false).unwrap();
    }
    let map = mount.extent_map(ino).unwrap();
    assert_eq!(map.len(), 4);
    assert_eq!(map[0].2, 1200);
    let mut stale = BlockRequest::new_write(map[0].1 * bs / u64::from(SECTOR),
        (1200 * bs / u64::from(SECTOR)) as u32, vec![0x83; (1200 * bs) as usize]);
    disk.submit_sync(&mut stale).unwrap();
    let original_free = mount.state_free_blocks();
    let mut pressure = Vec::new();
    loop {
        match mount.alloc_block_nofail(0) {
            Ok(block) => pressure.push(block),
            Err(ext4::MountError::NoSpace) => break,
            Err(error) => panic!("unexpected pressure error: {error:?}"),
        }
    }
    mount.commit_batch().unwrap();
    let free = mount.state_free_blocks();
    let original_map = mount.extent_map(ino).unwrap();
    for (completed, expected) in [(0, ext4::MountError::BlockIo), (1, ext4::MountError::NoSpace)] {
        mount.fail_data_write_after_for_tests(completed);
        assert_eq!(mount.write_at(ino, 600 * bs + 17, &[0x71]), Err(expected));
        assert_eq!(mount.extent_map(ino).unwrap(), original_map, "failed initialization never exposes the incomplete run");
        assert_eq!(mount.state_free_blocks(), free);
    }
    mount.write_at(ino, 600 * bs + 17, &[0x71]).unwrap();
    assert_eq!(mount.state_free_blocks(), free, "fallback allocates no mapping block");
    for block in pressure { mount.free_block(block).unwrap(); }
    assert_eq!(mount.state_free_blocks(), original_free, "temporary pressure owns and releases every block");
    mount.commit_batch().unwrap();
    drop(filesystem);
    let reopened = Mount::open(disk).unwrap();
    let inode = reopened.read_inode(ino).unwrap();
    for logical in 0..1200 {
        let bytes = reopened.read_file_block(&inode, logical).unwrap();
        for (offset, byte) in bytes.into_iter().enumerate() {
            assert_eq!(byte, if logical == 600 && offset == 17 { 0x71 } else { 0 });
        }
    }
    let path = std::env::temp_dir().join(format!("oxide-initialization-check-{}.img", std::process::id()));
    let mut check = std::fs::File::create_new(&path).unwrap();
    std::io::Write::write_all(&mut check, &backing.snapshot()).unwrap();
    drop(check);
    let output = std::process::Command::new("e2fsck").args(["-f", "-n"]).arg(&path).output();
    std::fs::remove_file(&path).unwrap();
    let output = output.unwrap();
    assert!(output.status.success(), "{}{}", String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr));
}

#[test]
fn same_generation_journal_aliases_keep_zero_initialization_in_redo() {
    common::boot_hosted_pmm();
    let disk: Arc<dyn BlockDevice> = CrashDisk::new(IMAGE, SECTOR);
    let filesystem = ext4::rootfs::Ext4Mount::open_with_data(disk.clone(), None, "data=journal").unwrap();
    let mount = &filesystem.state().mount;
    let bs = mount.sb.block_size as usize;
    let ino = mount.create_file(2, b"aliased", 0o600, 0, 0).unwrap();
    mount.write_at(ino, 0, &vec![0x9a; 3 * bs]).unwrap();
    let physical = mount.extent_map(ino).unwrap()[0].1;
    mount.begin_batch();
    mount.write_at(ino, 0, &vec![0x81; 3 * bs]).unwrap();
    mount.zero_range_inode(ino, 0, (3 * bs) as u64, false, false).unwrap();
    mount.write_at(ino, bs as u64 + 17, &[0x71]).unwrap();
    for block in physical..physical + 3 {
        assert!(read_fs_block(&disk, block, bs).iter().all(|&byte| byte == 0x9a),
            "old data alias must not be replaced through direct I/O");
    }
    mount.commit_batch().unwrap();
    let reopened = Mount::open(disk).unwrap();
    let inode = reopened.read_inode(ino).unwrap();
    for logical in 0..3 {
        for (offset, byte) in reopened.read_file_block(&inode, logical).unwrap().into_iter().enumerate() {
            assert_eq!(byte, if logical == 1 && offset == 17 { 0x71 } else { 0 });
        }
    }
}
