//! Truncation prepares mappings and block returns before publication.
extern crate alloc;
mod common;

#[test]
fn later_block_free_failure_preserves_mapping_and_allocation_counts() {
    common::boot_hosted_pmm();
    for (batch, legacy) in [(false, false), (true, false), (false, true), (true, true)] {
        let disk = common::crash::CrashDisk::new(include_bytes!("mini.img"), 512);
        let fs = ext4::rootfs::Ext4Mount::open_with_data(disk, None, "nodelalloc").unwrap();
        let m = &fs.state().mount;
        let ino = m.create_file(2, b"truncate", 0o600, 0, 0).unwrap();
        if legacy {
            let (mut raw, _) = m.read_inode_bytes(ino).unwrap();
            raw[0x20..0x24].fill(0);
            raw[0x28..0x28 + ext4::inode::I_BLOCK_LEN].fill(0);
            m.write_inode_bytes(ino, &raw).unwrap();
        }
        let logicals: [u32; 5] = if legacy { [0, 12, 14, 64, 80] } else { [0, 2, 4, 6, 8] };
        let bs = u64::from(m.sb.block_size);
        for logical in logicals { m.write_at(ino, u64::from(logical) * bs, &[0x51]).unwrap(); }
        let before = m.read_inode(ino).unwrap();
        let extents = m.extent_map(ino).unwrap();
        let free = m.state_free_blocks();
        if batch { m.begin_batch(); }
        m.fail_free_block_after_for_tests(1);
        assert_eq!(m.truncate_inode(ino, 0), Err(ext4::MountError::BlockIo));
        let after = m.read_inode(ino).unwrap();
        assert_eq!((after.size, after.i_blocks), (before.size, before.i_blocks));
        assert_eq!(m.extent_map(ino).unwrap(), extents);
        assert_eq!(m.state_free_blocks(), free);
        for logical in logicals { assert_eq!(m.read_file_block(&after, logical).unwrap()[0], 0x51); }
        m.truncate_inode(ino, 0).unwrap();
        assert!(m.extent_map(ino).unwrap().is_empty());
        assert_eq!(m.read_inode(ino).unwrap().i_blocks, 0);
    }
}
