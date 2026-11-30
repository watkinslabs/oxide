//! File sync owns its cached data; directory sync owns metadata, not future delalloc.
use super::*;

#[test]
fn directory_sync_preserves_unrelated_future_dirty_data_until_its_file_syncs() {
    let dev = CountingDev::new(IMAGE);
    let (fs, _sb) = mount(dev.clone());
    fs.state().mount.begin_batch();
    let file = create(&fs, b"/future-dirty");
    file.write(&[0x73; 4096]).unwrap();
    let ino = file.inode().ino() as u32;
    let root = fs.root().unwrap();
    let dir = File::new(Arc::clone(&root), Dentry::new_root(Arc::clone(&root)), OpenFlags::O_RDONLY);
    dir.vfs_fsync(false).unwrap();
    assert!(fs.state().mount.extent_map(ino).unwrap().is_empty(), "directory metadata commit does not allocate future file data");
    let mut bytes = [0; 4096];
    assert_eq!(file.inode().read(0, &mut bytes).unwrap(), bytes.len());
    assert_eq!(bytes, [0x73; 4096]);
    file.vfs_fsync(false).unwrap();
    let (reopened, _sb2) = mount(dev.crash_copy());
    let inode = reopened.state().lookup_inode_any(b"/future-dirty").unwrap();
    assert_eq!(inode.read(0, &mut bytes).unwrap(), bytes.len());
    assert_eq!(bytes, [0x73; 4096]);
}

#[test]
fn unchanged_file_sync_fences_completed_physical_overwrite_without_new_metadata() {
    let dev = CountingDev::new(IMAGE);
    let (fs, _sb) = mount(dev.clone());
    let file = create(&fs, b"/device-cache");
    file.write(&[0x47; 4096]).unwrap();
    file.vfs_fsync(false).unwrap();
    let ino = file.inode().ino() as u32;
    let physical = fs.state().mount.extent_map(ino).unwrap()[0].1;
    let bs = fs.state().mount.sb.block_size as usize;
    let before = dev.media.lock().unwrap().commits;
    // Model a completed metadata-free initialized overwrite at the device.
    // The file's cached pages are clean; sync must fence without re-journalling.
    let mut write = BlockRequest::new_write(physical * bs as u64 / u64::from(SECTOR),
        (bs / SECTOR as usize) as u32, vec![0x83; bs]);
    dev.submit_sync(&mut write).unwrap();
    assert!(dev.media.lock().unwrap().stable[physical as usize * bs..(physical as usize + 1) * bs]
        .iter().all(|&byte| byte == 0x47));
    dev.reset();
    file.vfs_fsync(false).unwrap();
    assert_eq!(dev.counts(), (0, 1));
    assert_eq!(dev.media.lock().unwrap().commits, 0);
    assert!(before != 0);
    let recovered = ext4::Mount::open(dev.crash_copy()).unwrap();
    let inode = recovered.read_inode(ino).unwrap();
    assert!(recovered.read_file_block(&inode, 0).unwrap().iter().all(|&byte| byte == 0x83));
}

#[test]
fn two_pass_nojournal_sync_has_one_durability_owner() {
    let dev = CountingDev::new(NOJOURNAL);
    let (fs, sb) = mount(dev.clone());
    let file = create(&fs, b"/single-sync-owner");
    file.write(&[0x59; 512]).unwrap();
    dev.reset();
    sb.sync_fs(false).unwrap();
    assert_eq!(dev.counts().1, 0, "the nonwaiting direct-data pass starts writes without a barrier");
    sb.sync_fs(true).unwrap();
    assert_eq!(dev.counts().1, 1, "one canonical commit completion owns the waiting durability fence");
    let reopened = ext4::Mount::open(dev.crash_copy()).unwrap();
    let inode = reopened.lookup_path(b"/single-sync-owner").unwrap();
    assert!(reopened.read_file_block(&reopened.read_inode(inode).unwrap(), 0).unwrap()[..512]
        .iter().all(|&byte| byte == 0x59));
}
