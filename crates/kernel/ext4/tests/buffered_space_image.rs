//! Bounded ext4 write admission on the one-MiB fixture.
extern crate alloc;
mod common;

use std::sync::Arc;
use vfs::fs::FileSystem;

#[test]
fn nodelalloc_reports_bytes_written_before_enospc() {
    common::boot_hosted_pmm();
    let image = include_bytes!("mini.img");
    let disk = common::crash::CrashDisk::new(image, 512);
    let fs = ext4::rootfs::Ext4Mount::open_with_data(disk, None, "nodelalloc").unwrap();
    let mount: Arc<dyn FileSystem> = fs.clone();
    let _sb = common::realize_sb(mount.clone(), mount.root(), 0xe471, "ext4".into());
    let inode = fs.state().create_at(b"/bounded", 0o600).unwrap();

    assert_eq!(inode.write(8192, &[]), Ok(0));
    assert_eq!(inode.size(), 0);
    let bytes = vec![0x5a; image.len()];
    let done = inode.write(0, &bytes).expect("return the prefix copied before ENOSPC");
    assert!(done > 0 && done < bytes.len());
    assert_eq!(inode.size(), done as u64);
    assert_eq!(inode.write(done as u64, &[1]), Err(vfs::VfsError::Enospc));
    let mut last = [0];
    assert_eq!(inode.read(done as u64 - 1, &mut last), Ok(1));
    assert_eq!(last, [0x5a]);
}

#[test]
fn delalloc_rejects_new_dirty_blocks_at_capacity() {
    common::boot_hosted_pmm();
    let image = include_bytes!("mini.img");
    for option in ["nodelalloc", "delalloc"] {
        let disk = common::crash::CrashDisk::new(image, 512);
        let fs = ext4::rootfs::Ext4Mount::open_with_data(disk, None, option).unwrap();
        let mount: Arc<dyn FileSystem> = fs.clone();
        let _sb = common::realize_sb(mount.clone(), mount.root(), 0xe471, "ext4".into());
        let inode = fs.state().create_at(b"/bounded", 0o600).unwrap();
        let bs = fs.state().mount.sb.block_size as usize;
        let bytes = vec![1; bs];
        let mut accepted = 0;
        let mut rejection = None;

        // Terminate one block past total media capacity even on a broken
        // filesystem. The guest version continues until ENOSPC.
        for offset in (0..image.len() + bs).step_by(bs) {
            match inode.write(offset as u64, &bytes) {
                Ok(n) => { assert_eq!(n, bs); accepted += n; }
                Err(err) => { rejection = Some(err); break; }
            }
        }
        eprintln!("{option} accepted {accepted} bytes on a {}-byte disk, errno {rejection:?}", image.len());
        assert_eq!(rejection, Some(vfs::VfsError::Enospc), "{option} must stop when no backing block remains");
    }
}

#[test]
fn delayed_holes_reduce_free_space_once_and_survive_sparse_writeback() {
    common::boot_hosted_pmm();
    let disk = common::crash::CrashDisk::new(include_bytes!("mini.img"), 512);
    let fs = ext4::rootfs::Ext4Mount::open_with_data(disk, None, "delalloc").unwrap();
    let mount: Arc<dyn FileSystem> = fs.clone();
    let sb = common::realize_sb(mount.clone(), mount.root(), 0xe471, "ext4".into());
    let file = fs.state().create_at(b"/sparse", 0o600).unwrap();
    let other = fs.state().create_at(b"/other", 0o600).unwrap();
    let fs_block = u64::from(fs.state().mount.sb.block_size);
    assert_eq!(fs_block, 1024);
    let free = || sb.statfs().unwrap().f_bfree;
    let initial = free();
    let ondisk_free = fs.state().mount.state_free_blocks();
    assert_eq!(file.write(3 * fs_block, &[0x37]), Ok(1));
    assert_eq!(file.write(3 * fs_block + 8, &[0x38]), Ok(1));
    assert_eq!(free(), initial - 1);
    assert_eq!(fs.state().mount.state_free_blocks(), ondisk_free);
    assert_eq!(other.write(0, &[0x44]), Ok(1));
    assert_eq!(free(), initial - 2);
    other.truncate(0).unwrap();
    assert_eq!(free(), initial - 1);
    file.i_mapping().unwrap().writeback().unwrap();
    assert_eq!(free(), initial - 1);
    let extents = fs.state().mount.extent_map(file.ino() as u32).unwrap();
    assert_eq!(extents.len(), 1);
    assert_eq!((extents[0].0, extents[0].2, extents[0].3), (3, 1, false));
    assert_eq!(fs.state().mount.state_free_blocks(), ondisk_free - 1);
    assert_eq!(file.write(3 * fs_block, &[0x39]), Ok(1));
    assert_eq!(free(), initial - 1);
}

#[test]
fn delayed_allocation_report_tracks_reserve_and_writeback() {
    common::boot_hosted_pmm();
    let disk = common::crash::CrashDisk::new(include_bytes!("mini.img"), 512);
    let fs = ext4::rootfs::Ext4Mount::open_with_data(disk, None, "delalloc").unwrap();
    let mount: Arc<dyn FileSystem> = fs.clone();
    let _sb = common::realize_sb(mount.clone(), mount.root(), 0xe471, "ext4".into());
    let file = fs.state().create_at(b"/reported", 0o600).unwrap();
    let block = u64::from(fs.state().mount.sb.block_size);

    assert_eq!(fs.state().mount.delayed_allocation_blocks(), 0);
    assert_eq!(file.write(2 * block, &[0x5a]), Ok(1));
    assert_eq!(fs.state().mount.delayed_allocation_blocks(), 1);
    file.i_mapping().unwrap().writeback().unwrap();
    assert_eq!(fs.state().mount.delayed_allocation_blocks(), 0);
}

#[test]
fn repeated_buffered_write_uses_the_existing_delayed_mapping() {
    common::boot_hosted_pmm();
    let disk = common::crash::CrashDisk::new(include_bytes!("mini.img"), 512);
    let fs = ext4::rootfs::Ext4Mount::open_with_data(disk, None, "delalloc").unwrap();
    let mount: Arc<dyn FileSystem> = fs.clone();
    let _sb = common::realize_sb(mount.clone(), mount.root(), 0xe471, "ext4".into());
    let file = fs.state().create_at(b"/repeat", 0o600).unwrap();
    let block = u64::from(fs.state().mount.sb.block_size);

    assert_eq!(file.write(3 * block, &[0x51]), Ok(1));
    fs.state().mount.reset_inode_read_count_for_tests();
    assert_eq!(file.write(3 * block + 8, &[0x52]), Ok(1));
    assert_eq!(fs.state().mount.inode_read_count_for_tests(), 0,
        "an in-core delayed mapping must answer a repeated buffered write");
    assert_eq!(file.write(4 * block, &[0x53]), Ok(1));
    assert!(fs.state().mount.inode_read_count_for_tests() > 0,
        "a new logical block still consults the durable extent map");
}

#[test]
fn shared_write_fault_claims_valid_blocks_and_rolls_back_failed_writeback() {
    common::boot_hosted_pmm();
    let disk = common::crash::CrashDisk::new(include_bytes!("mini.img"), 512);
    let fs = ext4::rootfs::Ext4Mount::open_with_data(disk, None, "delalloc").unwrap();
    let mount: Arc<dyn FileSystem> = fs.clone();
    let sb = common::realize_sb(mount.clone(), mount.root(), 0xe471, "ext4".into());
    let file = fs.state().create_at(b"/shared", 0o600).unwrap();
    file.truncate(2049).unwrap();
    let free = || sb.statfs().unwrap().f_bfree;
    let initial = free();
    let mapping = file.i_mapping().unwrap();
    let _frame = mapping.shared_frame(0).unwrap().unwrap();
    assert_eq!(free(), initial);
    for _ in 0..2 {
        file.mmap_page_mkwrite(0).unwrap();
        assert_eq!(free(), initial - 3);
    }
    let ino = file.ino() as u32;
    fs.state().mount.fail_next_data_write_for_tests();
    assert_eq!(mapping.writeback(), Err(()));
    assert!(fs.state().mount.extent_map(ino).unwrap().is_empty());
    assert_eq!(fs.state().mount.state_free_blocks(), initial);
    assert_eq!(free(), initial - 3);
    mapping.writeback().unwrap();
    assert_eq!(fs.state().mount.state_free_blocks(), initial - 3);
    assert_eq!(free(), initial - 3);
}

#[test]
fn simultaneous_writes_in_one_large_filesystem_block_share_one_claim() {
    use std::{fs as hostfs, process::Command, sync::Barrier, thread};
    common::boot_hosted_pmm();
    const BLOCK: u64 = 65536;
    let path = std::env::temp_dir().join(format!("oxide-delayed-large-{}.img", std::process::id()));
    let backing = hostfs::File::create_new(&path).unwrap();
    backing.set_len(256 * BLOCK).unwrap();
    let format = Command::new("mke2fs").args(["-q", "-F", "-t", "ext4", "-b", "65536", "-m", "0", "-N", "64", "-O", "none,extent,64bit,filetype"])
        .arg(&path).output().unwrap();
    let image = hostfs::read(&path).unwrap();
    hostfs::remove_file(path).unwrap();
    assert!(format.status.success(), "{}", String::from_utf8_lossy(&format.stderr));
    let disk = common::crash::CrashDisk::new(&image, 512);
    let fs = ext4::rootfs::Ext4Mount::open_with_data(disk, None, "delalloc").unwrap();
    let mount: Arc<dyn FileSystem> = fs.clone();
    let sb = common::realize_sb(mount.clone(), mount.root(), 0xe471, "ext4".into());
    let file = fs.state().create_at(b"/large-block", 0o600).unwrap();
    let free = || sb.statfs().unwrap().f_bfree;
    let initial = free();
    let barrier = Barrier::new(2);
    let offsets = [(12288, 0x81), (45056, 0x93)];
    thread::scope(|scope| {
        for (off, byte) in offsets {
            let file = file.clone();
            let barrier = &barrier;
            scope.spawn(move || { barrier.wait(); assert_eq!(file.write(off, &[byte]), Ok(1)); });
        }
    });
    assert_eq!(free(), initial - 1);
    assert_eq!(fs.state().mount.state_free_blocks(), initial);
    file.write(BLOCK + 1, &[0x8a]).unwrap();
    assert_eq!(free(), initial - 2);
    file.truncate(45057).unwrap();
    assert_eq!(free(), initial - 1);
    file.i_mapping().unwrap().writeback().unwrap();
    assert_eq!(fs.state().mount.state_free_blocks(), initial - 1);
    assert_eq!(free(), initial - 1);
    let ino = file.ino() as u32;
    let extents = fs.state().mount.extent_map(ino).unwrap();
    assert_eq!(extents.len(), 1);
    assert_eq!((extents[0].0, extents[0].2, extents[0].3), (0, 1, false));
    let raw = fs.state().mount.read_inode(ino).unwrap();
    let contents = fs.state().mount.read_file_block(&raw, 0).unwrap();
    for (off, byte) in offsets { assert_eq!(contents[off as usize], byte); }
    assert_eq!(contents[8192], 0);
}

#[test]
fn shared_write_fault_enospc_preserves_other_file_claims_and_releases_new_ones() {
    common::boot_hosted_pmm();
    let disk = common::crash::CrashDisk::new(include_bytes!("mini.img"), 512);
    let fs = ext4::rootfs::Ext4Mount::open_with_data(disk, None, "delalloc").unwrap();
    let mount: Arc<dyn FileSystem> = fs.clone();
    let sb = common::realize_sb(mount.clone(), mount.root(), 0xe471, "ext4".into());
    let file = fs.state().create_at(b"/mapping", 0o600).unwrap();
    let other = fs.state().create_at(b"/pending", 0o600).unwrap();
    let bs = u64::from(fs.state().mount.sb.block_size);
    let free = || sb.statfs().unwrap().f_bfree;
    file.truncate(4 * bs).unwrap();
    let initial = free();
    let reserved = fs.state().mount.metadata_reserve();
    let data = vec![0x48; ((initial - reserved - 2) * bs) as usize];
    assert_eq!(other.write(0, &data), Ok(data.len()));
    assert_eq!(free(), reserved + 2);
    assert_eq!(file.mmap_page_mkwrite(0), Err(vfs::VfsError::Enospc));
    assert_eq!(free(), reserved + 2);
    let mapping = file.i_mapping().unwrap();
    assert_eq!(mapping.cachestat(vfs::CachestatRange { first: 0, last: 0 }).nr_dirty, 0);
    assert_eq!(file.write(3 * bs, &[0x24]), Ok(1));
    assert_eq!(free(), reserved + 1);
}

#[test]
fn preallocation_and_buffered_writes_exchange_the_same_hole_claim() {
    common::boot_hosted_pmm();
    let disk = common::crash::CrashDisk::new(include_bytes!("mini.img"), 512);
    let fs = ext4::rootfs::Ext4Mount::open_with_data(disk, None, "delalloc").unwrap();
    let mount: Arc<dyn FileSystem> = fs.clone();
    let sb = common::realize_sb(mount.clone(), mount.root(), 0xe471, "ext4".into());
    let file = fs.state().create_at(b"/preallocate", 0o600).unwrap();
    let bs = u64::from(fs.state().mount.sb.block_size);
    let free = || sb.statfs().unwrap().f_bfree;
    let initial = free();
    assert_eq!(file.write(2 * bs, &[0x39]), Ok(1));
    assert_eq!(free(), initial - 1);
    file.fallocate(vfs::uapi::FALLOC_FL_KEEP_SIZE, bs, 2 * bs).unwrap();
    assert_eq!(fs.state().mount.state_free_blocks(), initial - 2);
    assert_eq!(free(), initial - 2);
    assert_eq!(file.write(bs + 1, &[0x23]), Ok(1));
    assert_eq!(free(), initial - 2);
    file.i_mapping().unwrap().writeback().unwrap();
    assert_eq!(free(), initial - 2);
    let raw = fs.state().mount.read_inode(file.ino() as u32).unwrap();
    assert_eq!(fs.state().mount.read_file_block(&raw, 1).unwrap()[1], 0x23);
    assert_eq!(fs.state().mount.read_file_block(&raw, 2).unwrap()[0], 0x39);
}

#[test]
fn truncate_then_regrow_keeps_discarded_subpage_blocks_sparse() {
    common::boot_hosted_pmm();
    let disk = common::crash::CrashDisk::new(include_bytes!("mini.img"), 512);
    let fs = ext4::rootfs::Ext4Mount::open_with_data(disk, None, "delalloc").unwrap();
    let mount: Arc<dyn FileSystem> = fs.clone();
    let sb = common::realize_sb(mount.clone(), mount.root(), 0xe471, "ext4".into());
    let file = fs.state().create_at(b"/partial-truncate", 0o600).unwrap();
    let bs = u64::from(fs.state().mount.sb.block_size);
    let initial = sb.statfs().unwrap().f_bfree;
    file.write(3 * bs, &[0x3c]).unwrap();
    file.truncate(1).unwrap();
    assert_eq!(sb.statfs().unwrap().f_bfree, initial);
    file.truncate(4 * bs).unwrap();
    file.i_mapping().unwrap().writeback().unwrap();
    assert!(fs.state().mount.extent_map(file.ino() as u32).unwrap().is_empty());
    assert_eq!(sb.statfs().unwrap().f_bfree, initial);
}

#[test]
fn sparse_write_moving_inline_data_claims_only_prefix_and_target() {
    common::boot_hosted_pmm();
    let disk = common::crash::CrashDisk::new(include_bytes!("mini.img"), 512);
    let fs = ext4::rootfs::Ext4Mount::open_with_data(disk, None, "delalloc").unwrap();
    let mount: Arc<dyn FileSystem> = fs.clone();
    let sb = common::realize_sb(mount.clone(), mount.root(), 0xe471, "ext4".into());
    let m = &fs.state().mount;
    let ino = m.create_file(2, b"inline-sparse", 0o600, 0, 0).unwrap();
    let (mut raw, _) = m.read_inode_bytes(ino).unwrap();
    raw[0x20..0x24].copy_from_slice(&ext4::inode::EXT4_INLINE_DATA_FL.to_le_bytes());
    raw[0x28..0x28 + ext4::inode::I_BLOCK_LEN].fill(0);
    raw[0x28] = 0x64;
    raw[4..8].copy_from_slice(&1u32.to_le_bytes());
    m.write_inode_bytes(ino, &raw).unwrap();
    let file = fs.state().wrap_file(ino).unwrap();
    let bs = u64::from(m.sb.block_size);
    let initial = sb.statfs().unwrap().f_bfree;
    assert_eq!(file.write(1, &[0x37]), Ok(1));
    assert_eq!(sb.statfs().unwrap().f_bfree, initial);
    assert_eq!(file.write(8192 * bs + 2, &[0x91]), Ok(1));
    assert_eq!(sb.statfs().unwrap().f_bfree, initial - 2);
    file.i_mapping().unwrap().writeback().unwrap();
    assert_eq!(sb.statfs().unwrap().f_bfree, initial - 2);
    let ranges = m.extent_map(ino).unwrap();
    assert_eq!(ranges.iter().map(|r| (r.0,r.2)).collect::<Vec<_>>(), [(0,1), (8192,1)]);
    let raw = m.read_inode(ino).unwrap();
    assert_eq!(&m.read_file_block(&raw, 0).unwrap()[..2], &[0x64,0x37]);
    assert_eq!(m.read_file_block(&raw, 8192).unwrap()[2], 0x91);
}

#[test]
fn legacy_direct_and_indirect_claims_transfer_to_the_bitmap() {
    common::boot_hosted_pmm();
    for option in ["delalloc", "nodelalloc"] {
        let disk = common::crash::CrashDisk::new(include_bytes!("mini.img"), 512);
        let fs = ext4::rootfs::Ext4Mount::open_with_data(disk, None, option).unwrap();
        let mount: Arc<dyn FileSystem> = fs.clone();
        let sb = common::realize_sb(mount.clone(), mount.root(), 0xe471, "ext4".into());
        let m = &fs.state().mount;
        let ino = m.create_file(2, b"indirect", 0o600, 0, 0).unwrap();
        let (mut raw, _) = m.read_inode_bytes(ino).unwrap();
        raw[0x20..0x24].fill(0);
        raw[0x28..0x28 + ext4::inode::I_BLOCK_LEN].fill(0);
        m.write_inode_bytes(ino, &raw).unwrap();
        let file = fs.state().wrap_file(ino).unwrap();
        let bs = u64::from(m.sb.block_size);
        let initial = sb.statfs().unwrap().f_bfree;
        for mode in [vfs::uapi::FALLOC_FL_ALLOCATE_RANGE, vfs::uapi::FALLOC_FL_KEEP_SIZE] {
            assert_eq!(file.fallocate(mode, 12 * bs, bs), Err(vfs::VfsError::Eopnotsupp));
            assert_eq!(file.size(), 0);
            assert_eq!(file.blocks(), 0);
            assert_eq!(sb.statfs().unwrap().f_bfree, initial);
        }
        assert_eq!(file.write(0, &[0x83]), Ok(1));
        assert_eq!(file.write(12 * bs, &[0x71]), Ok(1));
        if option == "delalloc" {
            assert_eq!(sb.statfs().unwrap().f_bfree, initial - 2);
            assert_eq!(m.state_free_blocks(), initial);
        } else {
            assert_eq!(m.state_free_blocks(), initial - 3);
        }
        file.i_mapping().unwrap().writeback().unwrap();
        assert_eq!(sb.statfs().unwrap().f_bfree, initial - 3);
        assert_eq!(m.state_free_blocks(), initial - 3);
        let inode = m.read_inode(ino).unwrap();
        assert_eq!(m.read_file_block(&inode, 0).unwrap()[0], 0x83);
        assert_eq!(m.read_file_block(&inode, 12).unwrap()[0], 0x71);
    }
}

#[test]
fn fiemap_and_seek_observe_delayed_runs_before_writeback() {
    use vfs::{Dentry, File, OpenFlags, SeekFrom};
    use vfs::inode::{FIEMAP_EXTENT_DELALLOC, FIEMAP_EXTENT_LAST, FIEMAP_EXTENT_UNKNOWN};
    common::boot_hosted_pmm();
    let disk = common::crash::CrashDisk::new(include_bytes!("mini.img"), 512);
    let fs = ext4::rootfs::Ext4Mount::open_with_data(disk, None, "delalloc").unwrap();
    let mount: Arc<dyn FileSystem> = fs.clone();
    let _sb = common::realize_sb(mount.clone(), mount.root(), 0xe471, "ext4".into());
    let file = fs.state().create_at(b"/fiemap-pending", 0o600).unwrap();
    let bs = u64::from(fs.state().mount.sb.block_size);
    file.write(3 * bs, &[0xc4]).unwrap();
    let mut extents = Vec::new();
    file.fiemap(0, u64::MAX, &mut |e| { extents.push(e); true }).unwrap();
    let entry = &extents[0];
    assert_eq!((entry.logical, entry.physical, entry.length, entry.flags),
        (3 * bs, 0, bs, FIEMAP_EXTENT_UNKNOWN | FIEMAP_EXTENT_DELALLOC | FIEMAP_EXTENT_LAST));
    let fd = File::new(Arc::clone(&file), Dentry::new_root(Arc::clone(&file)), OpenFlags::O_RDWR);
    assert_eq!(fd.seek(SeekFrom::Data, 0), Ok(3 * bs));
    assert_eq!(fd.seek(SeekFrom::Hole, (3 * bs) as i64), Ok(3 * bs + 1));
    file.i_mapping().unwrap().writeback().unwrap();
    extents.clear();
    file.fiemap(0, u64::MAX, &mut |e| { extents.push(e); true }).unwrap();
    assert_eq!(extents.len(), 1);
    assert_eq!(extents[0].flags, FIEMAP_EXTENT_LAST);
    assert_ne!(extents[0].physical, 0);
}

#[test]
fn sparse_dirty_file_at_capacity_has_room_to_publish_its_extent_tree() {
    common::boot_hosted_pmm();
    let disk = common::crash::CrashDisk::new(include_bytes!("mini.img"), 512);
    let fs = ext4::rootfs::Ext4Mount::open_with_data(disk, None, "delalloc").unwrap();
    let mount: Arc<dyn FileSystem> = fs.clone();
    let _sb = common::realize_sb(mount.clone(), mount.root(), 0xe471, "ext4".into());
    let file = fs.state().create_at(b"/sparse-capacity", 0o600).unwrap();
    let bs = u64::from(fs.state().mount.sb.block_size);
    let mut accepted = 0;
    for logical in 0..fs.state().mount.sb.blocks_count() {
        match file.write(2 * logical * bs, &[0x3b]) {
            Ok(1) => accepted += 1,
            Err(vfs::VfsError::Enospc) => break,
            other => panic!("unexpected buffered result {other:?}"),
        }
    }
    assert!(accepted > 100);
    file.i_mapping().unwrap().writeback().unwrap();
    let extents = fs.state().mount.extent_map(file.ino() as u32).unwrap();
    assert_eq!(extents.iter().map(|r| u64::from(r.2)).sum::<u64>(), accepted);
}

#[test]
fn partial_writeback_keeps_submitted_data_and_retries_only_unsubmitted_subblocks() {
    for batch in [true, false] {
        common::boot_hosted_pmm();
        let disk = common::crash::CrashDisk::new(include_bytes!("mini.img"), 512);
        let fs = ext4::rootfs::Ext4Mount::open_with_data(disk, None, "delalloc").unwrap();
        let mount: Arc<dyn FileSystem> = fs.clone();
        let sb = common::realize_sb(mount.clone(), mount.root(), 0xe471, "ext4".into());
        let m = &fs.state().mount;
        let file = fs.state().create_at(b"/partial", 0o600).unwrap();
        let free = m.state_free_blocks();
        let block = u64::from(m.sb.block_size);
        file.write(0, &[0x23]).unwrap();
        file.write(2 * block, &[0x73]).unwrap();
        if batch { m.begin_batch(); }
        m.fail_data_write_after_for_tests(1);
        let mapping = file.i_mapping().unwrap();
        assert_eq!(mapping.writeback(), Err(()));
        assert_eq!(mapping.reserved_bytes(), block);
        assert_eq!(sb.statfs().unwrap().f_bfree, free - 2);
        let raw = m.read_inode(file.ino() as u32).unwrap();
        assert_eq!(m.read_file_block(&raw, 0).unwrap()[0], 0x23);
        assert_eq!(raw.i_blocks as u64 * 512, block);
        assert_eq!(mapping.cachestat(vfs::CachestatRange { first: 0, last: 0 }).nr_dirty, 1);
        mapping.writeback().unwrap();
        assert_eq!(mapping.reserved_bytes(), 0);
        let raw = m.read_inode(file.ino() as u32).unwrap();
        assert_eq!(m.read_file_block(&raw, 2).unwrap()[0], 0x73);
    }
}

#[test]
fn overlapping_handles_charge_each_logical_block_once_on_error() {
    common::boot_hosted_pmm();
    let disk = common::crash::CrashDisk::new(include_bytes!("mini.img"), 512);
    let fs = ext4::rootfs::Ext4Mount::open_with_data(disk, None, "delalloc").unwrap();
    let mount: Arc<dyn FileSystem> = fs.clone();
    let sb = common::realize_sb(mount.clone(), mount.root(), 0xe471, "ext4".into());
    let m = &fs.state().mount;
    let first = fs.state().create_at(b"/first", 0o600).unwrap();
    let second = fs.state().create_at(b"/second", 0o600).unwrap();
    let free = m.state_free_blocks();
    first.write(0, &[0x21]).unwrap();
    second.write(0, &[0x42]).unwrap();
    m.begin_batch();
    let result: Result<(), _> = m.run_journaled(ext4::JournalCredits::new(8, 1), |_| {
        first.i_mapping().unwrap().writeback().unwrap();
        std::thread::scope(|threads| {
            threads.spawn(|| second.i_mapping().unwrap().writeback().unwrap()).join().unwrap();
        });
        Err(ext4::MountError::BlockIo)
    });
    assert_eq!(result, Err(ext4::MountError::BlockIo));
    let raw = m.read_inode(first.ino() as u32).unwrap();
    let reservation = first.i_mapping().unwrap().reserved_bytes();
    let block = u64::from(m.sb.block_size);
    assert_eq!(reservation + u64::from(raw.i_blocks) * 512, block,
        "first inode has {} sectors and {reservation} bytes reserved after its neighbor finished",
        raw.i_blocks);
    assert_eq!(sb.statfs().unwrap().f_bfree, free - 2);
    first.i_mapping().unwrap().writeback().unwrap();
    for (file, expected) in [(first, 0x21), (second, 0x42)] {
        let raw = m.read_inode(file.ino() as u32).unwrap();
        assert_eq!(m.read_file_block(&raw, 0).unwrap()[0], expected);
    }
}

#[test]
fn legacy_indirect_holes_stay_disconnected_until_data_and_inode_are_ready() {
    use block::{BlockDevice, BlockRequest};
    common::boot_hosted_pmm();
    let disk = common::crash::CrashDisk::new(include_bytes!("mini.img"), 512);
    let fs = ext4::rootfs::Ext4Mount::open_with_data(disk.clone(), None, "delalloc").unwrap();
    let m = &fs.state().mount;
    let ino = m.create_file(2, b"legacy-branch", 0o600, 0, 0).unwrap();
    let (mut raw, _) = m.read_inode_bytes(ino).unwrap();
    raw[0x20..0x24].fill(0);
    raw[0x28..0x28 + ext4::inode::I_BLOCK_LEN].fill(0);
    m.write_inode_bytes(ino, &raw).unwrap();
    let bs = u64::from(m.sb.block_size);
    m.write_at(ino, 12 * bs, &[0x81]).unwrap();
    m.truncate_inode(ino, 16 * bs).unwrap();
    let original = m.extent_map(ino).unwrap();
    let free = m.state_free_blocks();
    for fail in [ext4::Mount::fail_next_data_write_for_tests, ext4::Mount::fail_next_inode_write_for_tests] {
        m.run_journaled(ext4::JournalCredits::new(16, 2), |m| {
            fail(m);
            assert_eq!(m.write_at(ino, 13 * bs + 5, &[0x32]), Err(ext4::MountError::BlockIo));
            assert_eq!(m.extent_map(ino).unwrap(), original);
            assert_eq!(m.state_free_blocks(), free);
            Ok(())
        }).unwrap();
    }
    let reused = m.alloc_block(0).unwrap();
    let sectors = bs / 512;
    disk.submit_sync(&mut BlockRequest::new_write(reused * sectors, sectors as u32, vec![0xcc; bs as usize])).unwrap();
    m.free_block(reused).unwrap();
    m.write_at(ino, 13 * bs + 5, &[0x32]).unwrap();
    assert!(m.extent_map(ino).unwrap().iter().any(|&(l, p, n, _)| l <= 13 && 13 < l + n && p + u64::from(13 - l) == reused));
    let inode = m.read_inode(ino).unwrap();
    let bytes = m.read_file_block(&inode, 13).unwrap();
    assert_eq!(bytes[5], 0x32);
    assert!(bytes[..5].iter().chain(&bytes[6..]).all(|&byte| byte == 0));
}

#[test]
fn journaled_writeback_drains_a_dirty_run_across_credit_windows() {
    common::boot_hosted_pmm();
    let disk = common::crash::CrashDisk::new(include_bytes!("mini-j.img"), 512);
    let fs = ext4::rootfs::Ext4Mount::open_with_data(disk, None, "delalloc").unwrap();
    let mount: Arc<dyn FileSystem> = fs.clone();
    let _sb = common::realize_sb(mount.clone(), mount.root(), 0xe471, "ext4".into());
    let m = &fs.state().mount;
    let file = fs.state().create_at(b"/bounded-writeback", 0o600).unwrap();
    let block = m.sb.block_size as usize;
    let payload: Vec<u8> = (0..192 * block).map(|i| (i / block) as u8).collect();
    assert_eq!(file.write(0, &payload), Ok(payload.len()));
    let mapping = file.i_mapping().unwrap();
    mapping.writeback().unwrap();
    assert_eq!(mapping.reserved_bytes(), 0);
    let stat = mapping.cachestat(vfs::CachestatRange { first: 0, last: u64::MAX });
    assert_eq!((stat.nr_dirty, stat.nr_writeback), (0, 0));
    let ino = m.read_inode(file.ino() as u32).unwrap();
    for i in 0..192 {
        assert_eq!(m.read_file_block(&ino, i).unwrap(), vec![i as u8; block]);
    }
}
