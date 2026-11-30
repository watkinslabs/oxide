//! Legacy pointer removal visits present branches and publishes one coherent map.
extern crate alloc;
mod common;

const LOGICALS: [u32; 8] = [0, 12, 13, 268, 269, 65_804, 70_000, 90_000];
const RANGE_FIRST: u64 = 12;
const RANGE_END: u64 = 80_000;

fn fixture(batch: bool) -> (ext4::Mount, u32) {
    common::boot_hosted_pmm();
    let disk = common::crash::CrashDisk::new(include_bytes!("mini.img"), 512);
    let m = ext4::Mount::open(disk).unwrap();
    let ino = m.create_file(2, b"legacy-range", 0o600, 0, 0).unwrap();
    let (mut raw, _) = m.read_inode_bytes(ino).unwrap();
    raw[0x20..0x24].fill(0);
    raw[0x28..0x28 + ext4::inode::I_BLOCK_LEN].fill(0);
    m.write_inode_bytes(ino, &raw).unwrap();
    let bs = u64::from(m.sb.block_size);
    for (index, logical) in LOGICALS.into_iter().enumerate() {
        m.write_at(ino, u64::from(logical) * bs, &vec![0x41 + index as u8; bs as usize]).unwrap();
    }
    if batch { m.begin_batch(); }
    (m, ino)
}

fn check_payload(m: &ext4::Mount, ino: u32) {
    let raw = m.read_inode(ino).unwrap();
    for (index, logical) in LOGICALS.into_iter().enumerate() {
        assert!(m.read_file_block(&raw, logical).unwrap().iter().all(|byte| *byte == 0x41 + index as u8),
            "logical block {logical} lost its payload");
    }
}

#[test]
fn legacy_punch_later_free_failure_preserves_all_pointer_levels() {
    for batch in [false, true] {
        let (m, ino) = fixture(batch);
        let before = m.read_inode(ino).unwrap();
        let extents = m.extent_map(ino).unwrap();
        let free = m.state_free_blocks();
        let bs = u64::from(m.sb.block_size);
        m.fail_free_block_after_for_tests(1);
        assert_eq!(m.punch_hole_inode(ino, RANGE_FIRST * bs, (RANGE_END - RANGE_FIRST) * bs), Err(ext4::MountError::BlockIo));
        assert_eq!(m.read_inode(ino).unwrap(), before);
        assert_eq!(m.extent_map(ino).unwrap(), extents);
        assert_eq!(m.state_free_blocks(), free);
        check_payload(&m, ino);
    }
}

#[test]
fn legacy_range_metadata_preparation_failure_preserves_mapping_and_counts() {
    for batch in [false, true] {
        for truncate in [false, true] {
            let (m, ino) = fixture(batch);
            let before = m.read_inode(ino).unwrap();
            let extents = m.extent_map(ino).unwrap();
            let free = m.state_free_blocks();
            let bs = u64::from(m.sb.block_size);
            m.fail_metadata_write_after_for_tests(1);
            let result = if truncate { m.truncate_inode(ino, bs) }
                else { m.punch_hole_inode(ino, RANGE_FIRST * bs, (RANGE_END - RANGE_FIRST) * bs) };
            assert_eq!(result, Err(ext4::MountError::BlockIo));
            assert_eq!(m.read_inode(ino).unwrap(), before);
            assert_eq!(m.extent_map(ino).unwrap(), extents);
            assert_eq!(m.state_free_blocks(), free);
            check_payload(&m, ino);
        }
    }
}

#[test]
fn legacy_range_inode_preparation_failure_keeps_old_mapping() {
    let (m, ino) = fixture(true);
    let before = m.read_inode(ino).unwrap();
    let extents = m.extent_map(ino).unwrap();
    let free = m.state_free_blocks();
    let bs = u64::from(m.sb.block_size);
    m.fail_inode_write_for_tests(ino, 0);
    assert_eq!(m.punch_hole_inode(ino, RANGE_FIRST * bs, (RANGE_END - RANGE_FIRST) * bs), Err(ext4::MountError::BlockIo));
    assert_eq!(m.read_inode(ino).unwrap(), before);
    assert_eq!(m.extent_map(ino).unwrap(), extents);
    assert_eq!(m.state_free_blocks(), free);
    check_payload(&m, ino);
}

#[test]
fn sparse_legacy_range_visits_present_tables_instead_of_each_logical_hole() {
    let (m, ino) = fixture(true);
    let before = m.read_inode(ino).unwrap();
    let bs = u64::from(m.sb.block_size);
    m.reset_metadata_read_count_for_tests();
    m.punch_hole_inode(ino, RANGE_FIRST * bs, (RANGE_END - RANGE_FIRST) * bs).unwrap();
    let reads = m.metadata_read_count_for_tests();
    eprintln!("sparse legacy punch: {reads} canonical metadata lookups for {} logical blocks", RANGE_END - RANGE_FIRST);
    // The fixture has one single root, two double tables, and five triple
    // tables; only intersecting present tables plus ordinary inode/bitmap
    // publication are read. This bound includes cache hits and has headroom
    // for canonical free preparation; it excludes a per-logical-block walk.
    assert!(reads <= 64, "sparse removal performed {reads} metadata lookups");
    let after = m.read_inode(ino).unwrap();
    assert_eq!(after.size, before.size);
    assert_eq!(after.i_flags & ext4::inode::EXT4_EXTENTS_FL, 0);
    assert!(after.i_blocks < before.i_blocks);
    for (index, logical) in LOGICALS.into_iter().enumerate() {
        let data = m.read_file_block(&after, logical).unwrap();
        let expected = if (RANGE_FIRST..RANGE_END).contains(&u64::from(logical)) { 0 } else { 0x41 + index as u8 };
        assert!(data.iter().all(|byte| *byte == expected));
    }
    m.truncate_inode(ino, bs).unwrap();
    let final_inode = m.read_inode(ino).unwrap();
    assert_eq!(final_inode.i_blocks, bs / 512);
    assert!(m.read_file_block(&final_inode, 0).unwrap().iter().all(|byte| *byte == 0x41));
    m.commit_batch().unwrap();
}

#[test]
fn legacy_punch_partial_range_ending_at_block_boundary_zeros_only_requested_bytes() {
    let (m, ino) = fixture(true);
    let before = m.read_inode(ino).unwrap();
    let bs = u64::from(m.sb.block_size);
    m.punch_hole_inode(ino, 17, bs - 17).unwrap();
    let after = m.read_inode(ino).unwrap();
    assert_eq!((after.size, after.i_blocks), (before.size, before.i_blocks));
    let data = m.read_file_block(&after, 0).unwrap();
    assert!(data[..17].iter().all(|byte| *byte == 0x41));
    assert!(data[17..].iter().all(|byte| *byte == 0));
}

#[test]
fn legacy_truncate_growth_preserves_sparse_mapping_and_allocation_counts() {
    let (m, ino) = fixture(true);
    let before = m.read_inode(ino).unwrap();
    let free = m.state_free_blocks();
    let extents = m.extent_map(ino).unwrap();
    let bs = u64::from(m.sb.block_size);
    let size = 1_000_001 * bs;
    m.truncate_inode(ino, size).unwrap();
    let after = m.read_inode(ino).unwrap();
    assert_eq!(after.size, size);
    assert_eq!(after.i_blocks, before.i_blocks);
    assert_eq!(m.extent_map(ino).unwrap(), extents);
    assert_eq!(m.state_free_blocks(), free);
    assert!(m.read_file_block(&after, 1_000_000).unwrap().iter().all(|byte| *byte == 0));
}
