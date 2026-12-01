//! Completed metadata publication survives an enclosing handle error.
extern crate alloc;
mod common;

use std::sync::Arc;
use vfs::fs::FileSystem;

#[test]
fn completed_nested_writeback_survives_enclosing_handle_error() {
    for batch in [false, true] {
    common::boot_hosted_pmm();
    let disk = common::crash::CrashDisk::new(include_bytes!("mini.img"), 512);
    let fs = ext4::rootfs::Ext4Mount::open_with_data(disk.clone(), None, "delalloc").unwrap();
    let mount: Arc<dyn FileSystem> = fs.clone();
    let sb = common::realize_sb(mount.clone(), mount.root(), 0xe471, "ext4".into());
    let m = &fs.state().mount;
    let file = fs.state().create_at(b"/completed", 0o600).unwrap();
    let free = m.state_free_blocks();
    let block = u64::from(m.sb.block_size);
    file.write(0, &[0x71]).unwrap();
    if batch { m.begin_batch(); }
    let result: Result<(), _> = m.run_journaled(ext4::JournalCredits::new(8, 1), |_| {
        file.i_mapping().unwrap().writeback().unwrap();
        Err(ext4::MountError::BlockIo)
    });
    assert_eq!(result, Err(ext4::MountError::BlockIo));
    let raw = m.read_inode(file.ino() as u32).unwrap();
    assert_eq!(u64::from(raw.i_blocks) * 512, block);
    assert_eq!(file.i_mapping().unwrap().reserved_bytes(), 0);
    assert_eq!(sb.statfs().unwrap().f_bfree, free - 1);
    assert_eq!(m.read_file_block(&raw, 0).unwrap()[0], 0x71);
    m.commit_batch().unwrap();
    let image = std::env::temp_dir().join(format!("oxide-handle-publication-{}-{batch}.img", std::process::id()));
    std::fs::write(&image, disk.snapshot()).unwrap();
    let checked = std::process::Command::new("e2fsck").arg("-fn").arg(&image).output().unwrap();
    std::fs::remove_file(&image).unwrap();
    assert!(checked.status.success(), "independent checker rejected completed publication: {}{}",
        String::from_utf8_lossy(&checked.stdout), String::from_utf8_lossy(&checked.stderr));
    let reread = ext4::Mount::open(disk).unwrap();
    let persisted = reread.read_inode(file.ino() as u32).unwrap();
    assert_eq!(reread.read_file_block(&persisted, 0).unwrap()[0], 0x71);
    }
}

#[test]
fn enclosing_error_preserves_completed_neighbor_in_shared_inode_table() {
    common::boot_hosted_pmm();
    let disk = common::crash::CrashDisk::new(include_bytes!("mini.img"), 512);
    let fs = ext4::rootfs::Ext4Mount::open_with_data(disk, None, "delalloc").unwrap();
    let m = &fs.state().mount;
    let first = m.create_file(2, b"first", 0o600, 0, 0).unwrap();
    let second = m.create_file(2, b"second", 0o600, 0, 0).unwrap();
    let (mut a, _) = m.read_inode_bytes(first).unwrap();
    let (mut b, _) = m.read_inode_bytes(second).unwrap();
    m.begin_batch();
    let result: Result<(), _> = m.run_journaled(ext4::JournalCredits::new(1, 0), |m| {
        a[2..4].copy_from_slice(&121u16.to_le_bytes());
        m.write_inode_bytes(first, &a).unwrap();
        std::thread::scope(|threads| {
            threads.spawn(|| {
                b[2..4].copy_from_slice(&122u16.to_le_bytes());
                m.run_journaled(ext4::JournalCredits::new(1, 0), |m| m.write_inode_bytes(second, &b)).unwrap();
            }).join().unwrap();
        });
        a[2..4].copy_from_slice(&123u16.to_le_bytes());
        m.write_inode_bytes(first, &a).unwrap();
        Err(ext4::MountError::BlockIo)
    });
    assert_eq!(result, Err(ext4::MountError::BlockIo));
    let (after, _) = m.read_inode_bytes(second).unwrap();
    assert_eq!(u16::from_le_bytes(after[2..4].try_into().unwrap()), 122,
        "an enclosing handle must not undo another completed inode update");
}
