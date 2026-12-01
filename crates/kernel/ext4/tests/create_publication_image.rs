//! New inode ownership ends at namespace publication, not handle stop.
extern crate alloc;
mod common;

#[test]
fn initial_inode_write_failure_returns_every_create_slot_in_running_batch() {
    common::boot_hosted_pmm();
    let disk = common::crash::CrashDisk::new(include_bytes!("mini.img"), 512);
    let m = ext4::Mount::open(disk).unwrap();
    m.begin_batch();
    let free = m.state_free_inodes();
    let blocks = m.state_free_blocks();
    for kind in 0..5 {
        m.fail_next_inode_write_for_tests();
        let result = match kind {
            0 => m.create_file(2, b"failed-file", 0o600, 0, 0),
            1 => m.create_dir(2, b"failed-dir", 0o700, 0, 0),
            2 => m.create_symlink(2, b"failed-link", b"target", 0, 0),
            3 => m.create_mknod(2, b"failed-node", ext4::inode::S_IFIFO | 0o600, 0, 0, 0),
            _ => m.create_anonymous(2, 0o600),
        };
        assert_eq!(result, Err(ext4::MountError::BlockIo), "kind {kind}");
        assert_eq!(m.state_free_inodes(), free, "kind {kind} leaked a slot");
        assert_eq!(m.state_free_blocks(), blocks, "kind {kind} leaked a block");
    }
    let dir = m.create_dir(2, b"valid-directory", 0o700, 0, 0).unwrap();
    assert_eq!(m.read_inode(dir).unwrap().links_count, 2);
}

#[test]
fn initialized_new_directory_is_reclaimed_when_block_allocation_fails() {
    common::boot_hosted_pmm();
    let disk = common::crash::CrashDisk::new(include_bytes!("mini.img"), 512);
    let m = ext4::Mount::open(disk).unwrap();
    m.begin_batch();
    let free = m.state_free_inodes();
    let blocks = m.state_free_blocks();
    m.fail_next_alloc_block_for_tests();
    assert_eq!(m.create_dir(2, b"unpublished", 0o700, 0, 0), Err(ext4::MountError::BlockIo));
    assert!(m.lookup_path(b"/unpublished").is_err());
    assert_eq!(m.state_free_inodes(), free);
    assert_eq!(m.state_free_blocks(), blocks);
    m.create_dir(2, b"retry", 0o700, 0, 0).unwrap();
}

#[test]
fn failed_slow_symlink_does_not_leak_initialized_inode_or_data_blocks() {
    common::boot_hosted_pmm();
    let disk = common::crash::CrashDisk::new(include_bytes!("mini.img"), 512);
    let m = ext4::Mount::open(disk).unwrap();
    m.begin_batch();
    let free = m.state_free_inodes();
    let blocks = m.state_free_blocks();
    m.fail_next_data_write_for_tests();
    assert_eq!(m.create_symlink(2, b"long", &[b'x'; 80], 0, 0), Err(ext4::MountError::BlockIo));
    assert!(m.lookup_path(b"/long").is_err());
    assert_eq!(m.state_free_inodes(), free);
    assert_eq!(m.state_free_blocks(), blocks);
}
