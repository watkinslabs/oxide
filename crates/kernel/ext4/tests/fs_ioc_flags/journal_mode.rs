use super::*;

#[test]
fn ext4_journal_data_toggle_drains_writes_and_persists_each_requested_mode() {
    common::boot_hosted_pmm();
    for (image, journal) in [(IMAGE, true), (include_bytes!("../mini.img").as_slice(), false)] {
        let disk = common::crash::CrashDisk::new(image, SECTOR);
        let fs = ext4::rootfs::Ext4Mount::open_with_data(disk.clone(), None, "nodelalloc").unwrap();
        let mount: Arc<dyn FileSystem> = fs.clone();
        let _sb = common::realize_sb(mount.clone(), mount.root(), 0xe471, String::from("ext4"));
        let st = fs.state();
        let inode = st.create_at(b"/journal-data.txt", 0o600).unwrap();
        let ino = st.lookup_path(b"/journal-data.txt").unwrap();
        let flags = inode.fileattr_get().unwrap().flags;
        for (enable, byte) in [(true, 0xa5), (false, 0x67)] {
            inode.write(0, &[byte; 512]).unwrap();
            let requested = if enable { flags | FS_JOURNAL_DATA_FL } else { flags };
            inode.fileattr_set(&FileAttr { flags: requested, ..Default::default() }).unwrap_or_else(|e| panic!("journal={journal}, enable={enable}: {e:?}"));
            let raw = st.mount.read_inode(ino).unwrap();
            assert_eq!(raw.i_flags & FS_JOURNAL_DATA_FL != 0, enable && journal);
            assert_eq!(inode.fileattr_get().unwrap().flags & FS_JOURNAL_DATA_FL != 0, enable && journal);
            if journal {
                let reopened = ext4::Mount::open(common::crash::CrashDisk::new(&disk.snapshot(), SECTOR)).unwrap();
                let durable = reopened.read_inode(ino).unwrap();
                assert_eq!(durable.i_flags & FS_JOURNAL_DATA_FL != 0, enable);
                assert_eq!(&reopened.read_file_block(&durable, 0).unwrap()[..512], &[byte; 512]);
            }
        }
    }
}

#[test]
fn journal_mode_write_failure_preserves_flags_and_dirty_data_for_retry() {
    common::boot_hosted_pmm();
    let disk = common::crash::CrashDisk::new(IMAGE, SECTOR);
    let fs = ext4::rootfs::Ext4Mount::open_with_data(disk.clone(), None, "data=writeback,nodelalloc").unwrap();
    let mount: Arc<dyn FileSystem> = fs.clone();
    let _sb = common::realize_sb(mount.clone(), mount.root(), 0xe471, String::from("ext4"));
    let st = fs.state();
    let inode = st.create_at(b"/retry", 0o600).unwrap();
    let ino = st.lookup_path(b"/retry").unwrap();
    st.mount.begin_batch();
    let flags = inode.fileattr_get().unwrap().flags;
    let on = FileAttr { flags: flags | FS_JOURNAL_DATA_FL, ..Default::default() };
    let off = FileAttr { flags, ..Default::default() };
    inode.write(0, &[0x44; 512]).unwrap();
    st.mount.fail_next_data_write_for_tests();
    assert_eq!(inode.fileattr_set(&on), Err(VfsError::Eio));
    assert_eq!(inode.fileattr_get().unwrap().flags & FS_JOURNAL_DATA_FL, 0);
    inode.fileattr_set(&on).unwrap();
    st.mount.fail_next_inode_write_for_tests();
    assert_eq!(inode.fileattr_set(&off), Err(VfsError::Eio));
    assert_ne!(inode.fileattr_get().unwrap().flags & FS_JOURNAL_DATA_FL, 0);
    inode.fileattr_set(&off).unwrap();
    let restored = ext4::Mount::open(common::crash::CrashDisk::new(&disk.snapshot(), SECTOR)).unwrap();
    let raw = restored.read_inode(ino).unwrap();
    assert_eq!(raw.i_flags & FS_JOURNAL_DATA_FL, 0);
    assert_eq!(&restored.read_file_block(&raw, 0).unwrap()[..512], &[0x44; 512]);
}

#[test]
fn journal_mode_after_failed_journal_commit_stays_read_only() {
    use common::crash::{CrashDisk, CrashPoint};
    common::boot_hosted_pmm();
    let disk = CrashDisk::new(IMAGE, SECTOR);
    let (fs, _sb) = mount(disk.clone());
    let st = fs.state();
    let inode = st.create_at(b"/aborted", 0o600).unwrap();
    let ino = st.lookup_path(b"/aborted").unwrap();
    st.mount.commit_batch().unwrap();
    let base = inode.fileattr_get().unwrap().flags;
    let want = FileAttr { flags: base | FS_JOURNAL_DATA_FL, ..Default::default() };
    let jsb = st.mount.extent_map(st.mount.sb.journal_inum).unwrap()[0].1;
    disk.arm(jsb * u64::from(st.mount.sb.block_size / SECTOR), CrashPoint::ErrorAtCommit);
    assert_eq!(inode.fileattr_set(&want), Err(VfsError::Eio));
    assert!(disk.crashed());
    assert_eq!(inode.fileattr_set(&want), Err(VfsError::Erofs));
    let ordinary = FileAttr { flags: want.flags | FS_NODUMP_FL, ..Default::default() };
    assert_eq!(inode.fileattr_set(&ordinary), Err(VfsError::Erofs),
        "ordinary flag publication must preserve canonical aborted-journal errno too");
    let restored = ext4::Mount::open(CrashDisk::new(&disk.snapshot(), SECTOR)).unwrap();
    assert_eq!(restored.read_inode(ino).unwrap().i_flags & FS_JOURNAL_DATA_FL, 0);
}

#[test]
fn journal_mode_and_dax_refuse_incompatible_transitions() {
    let (fs, _sb) = mount(shared_disk());
    let inode = fs.state().create_at(b"/dax-mode", 0o600).unwrap();
    let flags = inode.fileattr_get().unwrap().flags;
    let want = FileAttr { flags: flags | FS_JOURNAL_DATA_FL, ..Default::default() };
    inode.set_i_flags(inode.i_flags() | vfs::inode::S_DAX);
    assert_eq!(inode.fileattr_set(&want), Err(VfsError::Ebusy));
    inode.set_i_flags(inode.i_flags() & !vfs::inode::S_DAX);
    inode.fileattr_set(&FileAttr { flags: flags | FS_DAX_FL, ..Default::default() }).unwrap();
    assert_eq!(inode.fileattr_set(&want), Err(VfsError::Eopnotsupp));
    assert_eq!(inode.fileattr_get().unwrap().flags & FS_JOURNAL_DATA_FL, 0);
}

#[test]
fn live_toggle_moves_mapped_data_through_journal_then_back_to_home_writes() {
    common::boot_hosted_pmm();
    let disk = common::crash::CrashDisk::new(IMAGE, SECTOR);
    let fs = ext4::rootfs::Ext4Mount::open_with_data(disk.clone(), None, "data=writeback,nodelalloc").unwrap();
    let mount: Arc<dyn FileSystem> = fs.clone();
    let _sb = common::realize_sb(mount.clone(), mount.root(), 0xe471, String::from("ext4"));
    let st = fs.state();
    let ino = st.mount.create_file(2, b"live-mapped", 0o600, 0, 0).unwrap();
    st.mount.write_at(ino, 0, &[0x10; 512]).unwrap();
    let inode = st.wrap_file(ino).unwrap();
    let flags = inode.fileattr_get().unwrap().flags;
    let raw_offset = (st.mount.extent_map(ino).unwrap()[0].1 * u64::from(st.mount.sb.block_size)) as usize;
    let home = || disk.snapshot()[raw_offset];
    let mapping = inode.i_mapping().unwrap();
    let store = |byte| {
        inode.mmap_page_mkwrite(0).unwrap();
        let frame = mapping.shared_frame(0).unwrap().unwrap();
        // SAFETY: this prospective shared mapping reference pins the managed frame.
        unsafe { *pmm::setup::frame_ptr(frame.pa).unwrap() = byte; }
        // SAFETY: no PTE was installed, so the prospective reference returns here.
        if frame.map_ref_held { unsafe { pmm::setup::rmap_aware_dec_and_maybe_free(frame.pa); } }
        mapping.writeback().unwrap();
    };
    st.mount.commit_batch().unwrap();
    assert_eq!(home(), 0x10);
    st.mount.begin_batch();
    inode.fileattr_set(&FileAttr { flags: flags | FS_JOURNAL_DATA_FL, ..Default::default() }).unwrap();
    store(0x33);
    assert_eq!(home(), 0x10);
    assert_eq!(st.mount.read_file_block(&st.mount.read_inode(ino).unwrap(), 0).unwrap()[0], 0x33);
    inode.fileattr_set(&FileAttr { flags, ..Default::default() }).unwrap();
    assert_eq!(home(), 0x33);
    store(0x77);
    assert_eq!(home(), 0x77);
}

#[test]
fn journal_mode_change_does_not_allocate_another_files_future_dirty_data() {
    common::boot_hosted_pmm();
    let disk = common::crash::CrashDisk::new(IMAGE, SECTOR);
    let fs = ext4::rootfs::Ext4Mount::open_with_data(disk, None, "data=ordered,delalloc").unwrap();
    let mount: Arc<dyn FileSystem> = fs.clone();
    let _sb = common::realize_sb(mount.clone(), mount.root(), 0xe472, String::from("ext4"));
    let target = fs.state().create_at(b"/mode-only", 0o600).unwrap();
    let future = fs.state().create_at(b"/future-dirty", 0o600).unwrap();
    let future_ino = fs.state().lookup_path(b"/future-dirty").unwrap();
    fs.state().mount.begin_batch();
    future.write(0, &[0x91; 512]).unwrap();
    let reservation = future.i_mapping().unwrap().reserved_bytes();
    assert!(reservation > 0);
    assert!(fs.state().mount.extent_map(future_ino).unwrap().is_empty());
    let flags = target.fileattr_get().unwrap().flags;
    target.fileattr_set(&FileAttr { flags: flags | FS_JOURNAL_DATA_FL, ..Default::default() }).unwrap();
    assert!(fs.state().mount.extent_map(future_ino).unwrap().is_empty(),
        "mode publication must not execute another inode's future allocation work");
    assert_eq!(future.i_mapping().unwrap().reserved_bytes(), reservation);
    let mut payload = [0; 512];
    assert_eq!(future.read(0, &mut payload).unwrap(), 512);
    assert_eq!(payload, [0x91; 512]);
}
