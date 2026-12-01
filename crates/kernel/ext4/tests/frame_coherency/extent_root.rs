use super::*;

#[test]
fn existing_frame_store_reads_after_converted_extent_leaf_is_reallocated_as_data() {
    common::boot_hosted_pmm();
    let disk = common::crash::CrashDisk::new(IMAGE, SECTOR);
    let (fs, _sb) = open_with_sb(disk.clone());
    let m = &fs.state().mount;
    let bs = u64::from(m.sb.block_size);
    let ino = m.create_file(2, b"shader-index", 0o600, 0, 0).unwrap();
    m.fallocate_inode(ino, 0, 256 * bs, false).unwrap();
    for block in [48, 96, 144, 192] {
        m.write_at(ino, block * bs, &[0x4d]).unwrap();
    }
    let old = m.read_inode(ino).unwrap();
    let header = ext4::parse_extent_header(&old.i_block).unwrap();
    assert_eq!((header.depth, header.entries), (1, 1), "fixture requires one external leaf");
    let leaf = ext4::inode::parse_extent_idx(&old.i_block, &header, 0).unwrap().leaf_lba();
    let open = fs.state().wrap_file(ino).unwrap();
    let mut byte = [0];
    assert_eq!(open.read(0, &mut byte).unwrap(), 1);

    let payload = vec![0x37; (256 * bs) as usize];
    m.write_at(ino, 0, &payload).unwrap();
    m.commit_batch().unwrap();
    let current = m.read_inode(ino).unwrap();
    assert_eq!(ext4::parse_extent_header(&current.i_block).unwrap().depth, 0,
        "conversion must have returned the leaf to the allocator");

    // mini.img places hello.txt immediately before the isolated free block
    // used for this leaf. Extend its existing run through that physical goal.
    let other = fs.state().lookup_path(b"/hello.txt").unwrap();
    let before = m.extent_map(other).unwrap();
    assert_eq!(before, vec![(0, leaf - 1, 1, false)]);
    m.fallocate_inode(other, bs, bs, false).unwrap();
    m.write_at(other, bs, &vec![0x65; bs as usize]).unwrap();
    assert!(m.extent_map(other).unwrap().iter().any(|&(logical, start, count, unwritten)|
        !unwritten && logical <= 1 && 1 - logical < count && start + u64::from(1 - logical) == leaf),
        "another inode must own the old metadata block as written data");
    m.commit_batch().unwrap();
    let logical = 224;
    let page = u64::from(logical) * bs / PG as u64;
    let mapping = open.i_mapping().unwrap();
    assert_eq!(mapping.cachestat(vfs::CachestatRange { first: page, last: page }).nr_cache, 0,
        "the retained file must have to resolve this cold page");
    assert!(m.read_file_block(&old, logical).is_err(), "old root must fail against the reused leaf");
    assert_eq!(open.read(u64::from(logical) * bs, &mut byte).unwrap(), 1);
    assert_eq!(byte, [0x37]);
    assert_eq!(common::fsck::e2fsck_clean(&disk.snapshot()), Some(true));
}
