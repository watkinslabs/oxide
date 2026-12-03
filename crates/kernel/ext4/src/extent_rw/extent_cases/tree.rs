use super::*;

#[test]
fn test_remove_space_tail_and_hole_punch() {
    let f = Image::new(&[(10,100,10,false),(30,200,10,false)], 40);
    let bs = u64::from(f.mount.sb.block_size);
    f.mount.punch_hole_inode(f.ino, 12 * bs, 6 * bs).unwrap();
    f.expect(&[(10,100,2,false),(18,108,2,false),(30,200,10,false)]);
    f.mount.punch_hole_inode(f.ino, 18 * bs, 2 * bs).unwrap();
    f.expect(&[(10,100,2,false),(30,200,10,false)]);
    f.mount.truncate_inode(f.ino, 11 * bs).unwrap();
    f.expect(&[(10,100,1,false)]);
}

#[test]
fn test_collapse_range() {
    let f = Image::new(&[(0,200,2,false),(2,500,2,false),(4,202,3,false),(8,600,2,true)], 10);
    let bs = u64::from(f.mount.sb.block_size);
    let free = f.mount.state_free_blocks();
    f.mount.collapse_range_inode(f.ino, 2 * bs, 2 * bs).unwrap();
    f.expect(&[(0,200,5,false), (6,600,2,true)]);
    assert_eq!(f.mount.read_inode(f.ino).unwrap().size, 8 * bs);
    assert_eq!(f.mount.state_free_blocks(), free + 2);
}

#[test]
fn test_insert_range() {
    let f = Image::new(&[(0,200,6,false),(8,400,2,true)], 10);
    let bs = u64::from(f.mount.sb.block_size);
    f.mount.insert_range_inode(f.ino, 2 * bs, 3 * bs).unwrap();
    f.expect(&[(0,200,2,false),(5,202,4,false),(11,400,2,true)]);
    assert_eq!(f.mount.read_inode(f.ino).unwrap().size, 13 * bs);
}

#[test]
fn test_insert_extent_merge_and_nomerge() {
    let mut runs = alloc::vec![];
    for (lblk, phys, len) in [(10,100,5),(20,110,5),(15,105,3)] {
        Mount::insert_extent_record(&mut runs, extent_run(lblk, phys, len, false)).unwrap();
    }
    assert_eq!(runs, [extent_run(10,100,8,false), extent_run(20,110,5,false)]);
    Mount::insert_extent_record(&mut runs, extent_run(18,108,2,false)).unwrap();
    assert_eq!(runs, [extent_run(10,100,15,false)]);
}

#[test]
fn test_ext_block_csum_verify() {
    let f = Image::new(&[], 0);
    let bs = 4096;
    let mut block = vec![0; bs];
    let header = inode::ExtentHeader { magic: inode::EXT4_EXT_MAGIC,
        depth: 0, entries: 1, max: crate::csum::extent_block_max(&f.mount.sb, bs), generation: 0 };
    inode::write_extent_header_slice(&mut block, &header);
    inode::write_inline_extent_slice(&mut block, 0, &extent_run(10,100,5,false));
    crate::csum::stamp_extent_block_csum(&f.mount.sb, f.ino, 0, &mut block);
    assert!(crate::csum::verify_extent_block_csum(&f.mount.sb, f.ino, 0, &block));
    block[bs-4] ^= 1;
    assert!(!crate::csum::verify_extent_block_csum(&f.mount.sb, f.ino, 0, &block));
}

#[test]
fn test_ext_check_corruptions() {
    let f = Image::new(&[(10,100,4,false)], 23);
    let base = f.mount.read_inode(f.ino).unwrap();
    let mut raw = base;
    raw.i_block[..2].copy_from_slice(&0xdead_u16.to_le_bytes());
    assert_eq!(f.mount.resolve_pblock(&raw, 10), Err(crate::MountError::Inode(inode::InodeError::BadExtentMagic)));
    raw = base;
    raw.i_block[2..4].copy_from_slice(&5u16.to_le_bytes());
    assert_eq!(f.mount.resolve_pblock(&raw, 10), Err(crate::MountError::Inode(inode::InodeError::TooManyExtents)));
    for phys in [1, f.mount.sb.blocks_count()] {
        raw = base;
        inode::write_inline_extent(&mut raw.i_block, 0, &extent_run(10,phys,4,false));
        assert_eq!(f.mount.resolve_pblock(&raw, 10), Err(crate::MountError::BadBlock));
    }
}

#[test]
fn conversion_metadata_eio_preserves_entire_extent_and_every_disk_byte() {
    let runs = [(0,80,1,false),(2,82,1,false),(4,84,1,false),(10,100,3,true)];
    let f = Image::new(&runs, 23);
    let free = f.mount.state_free_blocks();
    f.mount.fail_next_extent_block_write_for_tests();
    assert_eq!(f.mount.convert_unwritten_range(f.ino, &[(11,1)]), Err(crate::MountError::BlockIo));
    f.expect(&runs);
    assert_eq!(f.mount.state_free_blocks(), free);
    let bs = u64::from(f.mount.sb.block_size);
    let disk = crate::mount::read_byte_range_pub(&*f.mount.dev, 100 * bs, (3 * bs) as usize).unwrap();
    assert!(disk.iter().all(|&b| b == b'X'));
}

#[test]
fn full_external_leaf_conversion_preserves_prefix_and_checksums() {
    let f = Image::new(&[(0,80,1,false),(2,82,1,false),(4,84,1,false),(6,86,1,false),(10,100,3,true)], 23);
    let before = f.mount.read_inode(f.ino).unwrap();
    assert_eq!(inode::parse_extent_header(&before.i_block).unwrap().depth, 1);
    while f.mount.alloc_block_nofail(0).is_ok() {}
    f.mount.convert_unwritten_range(f.ino, &[(10,2)]).unwrap();
    let after = f.mount.read_inode(f.ino).unwrap();
    assert_eq!(before.i_blocks, after.i_blocks);
    for lb in 10..=12 {
        let bytes = f.mount.read_file_block(&after, lb).unwrap();
        assert!(bytes.iter().all(|&b| b == if lb == 12 { 0 } else { b'X' }));
    }
}

#[test]
fn test_remove_space_multilevel_collapse() {
    let runs = [(10,100,5,false),(20,200,5,false),(40,300,5,true),(50,400,5,false)];
    let f = Image::new(&runs, 55);
    let bs = f.mount.sb.block_size as usize;
    let (mut raw, _) = f.mount.read_inode_bytes(f.ino).unwrap();
    let generation = Mount::inode_generation(&raw);
    let mut indices = Vec::new();
    for chunk in runs.chunks(2) {
        let lba = f.mount.alloc_block_nofail(0).unwrap();
        let mut leaf = vec![0; bs];
        let extents: Vec<_> = chunk.iter().map(|&(l,p,n,u)| extent_run(l,p,n,u)).collect();
        let h = inode::ExtentHeader { magic: inode::EXT4_EXT_MAGIC, entries: 2, depth: 0,
            max: crate::csum::extent_block_max(&f.mount.sb, bs), generation: 0 };
        Mount::write_slice_extents(&mut leaf, h, &extents);
        f.mount.write_extent_block(f.ino, generation, lba, &mut leaf).unwrap();
        indices.push(Mount::idx_for_lba(chunk[0].0, lba));
    }
    let root: &mut [u8; inode::I_BLOCK_LEN] = (&mut raw[0x28..0x28+inode::I_BLOCK_LEN]).try_into().unwrap();
    let mut h = inode::parse_extent_header(root).unwrap();
    h.depth = 1;
    Mount::write_inline_indices(root, h, &indices);
    raw[0x1c..0x20].copy_from_slice(&(22 * f.mount.sb.sectors_per_block()).to_le_bytes());
    f.mount.write_inode_bytes_data(f.ino, &raw).unwrap();
    f.expect(&runs);
    let free = f.mount.state_free_blocks();
    f.mount.truncate_inode(f.ino, 0).unwrap();
    let empty = f.mount.read_inode(f.ino).unwrap();
    let h = inode::parse_extent_header(&empty.i_block).unwrap();
    assert_eq!((h.depth, h.entries, h.max), (0, 0, 4));
    assert_eq!(f.mount.state_free_blocks(), free + 22);
}

#[test]
fn test_zero_range_and_write_zeroes() {
    let f = Image::new(&[(0,200,6,false)], 6);
    let bs = u64::from(f.mount.sb.block_size);
    f.mount.zero_range_inode(f.ino, 2*bs, 6*bs, false, false).unwrap();
    let runs = f.mount.extent_map(f.ino).unwrap();
    assert_eq!(runs[0], (0, 200, 2, false));
    assert_eq!(runs[1], (2, 202, 4, true));
    let mut next = 0;
    for &(start, phys, len, unwritten) in &runs {
        assert_eq!(start, next);
        if start < 6 { assert_eq!(phys, 200 + u64::from(start)); }
        assert_eq!(unwritten, start >= 2);
        next += len;
    }
    assert_eq!(next, 8);
    assert_eq!(f.mount.read_inode(f.ino).unwrap().size, 8*bs);
    let f = Image::new(&[(0,300,2,true)], 2);
    f.mount.zero_range_inode(f.ino, 0, 4*bs, false, true).unwrap();
    let inode = f.mount.read_inode(f.ino).unwrap();
    assert_eq!(inode.size, 4*bs);
    let mut next = 0;
    for (start, phys, len, unwritten) in f.mount.extent_map(f.ino).unwrap() {
        assert_eq!(start, next);
        if start < 2 { assert_eq!(phys, 300 + u64::from(start)); }
        assert!(!unwritten);
        let raw = crate::mount::read_byte_range_pub(&*f.mount.dev, phys*bs, (u64::from(len)*bs) as usize).unwrap();
        assert!(raw.iter().all(|&byte| byte==0));
        next += len;
    }
    assert_eq!(next, 4);
}

#[test]
fn write_zeroes_failure_keeps_initialized_prefix_inside_eof() {
    let f = Image::new(&[(2,300,1,true), (3,400,1,true)], 1);
    let bs = u64::from(f.mount.sb.block_size);
    f.mount.fail_inode_write_for_tests(f.ino, 1);
    assert_eq!(f.mount.zero_range_inode(f.ino, 2*bs, 2*bs, false, true),
        Err(crate::MountError::BlockIo));
    let raw = f.mount.read_inode(f.ino).unwrap();
    let initialized_end = f.mount.extent_map(f.ino).unwrap().into_iter()
        .filter(|&(_, _, _, unwritten)| !unwritten)
        .map(|(start, _, len, _)| u64::from(start + len) * bs).max().unwrap_or(0);
    assert!(raw.size >= initialized_end,
        "partially initialized zero range must publish a matching durable EOF");
}

#[test]
fn test_map_blocks_alloc_overlap_and_enospc() {
    let f = Image::new(&[(15,200,5,false)], 20);
    let bs = u64::from(f.mount.sb.block_size);
    let free = f.mount.state_free_blocks();
    f.mount.fallocate_inode(f.ino, 10*bs, 10*bs, true).unwrap();
    let runs = f.mount.extent_map(f.ino).unwrap();
    assert_eq!(runs.last(), Some(&(15,200,5,false)));
    assert_eq!(runs.iter().filter(|r| r.3).map(|r| r.2).sum::<u32>(), 5);
    assert_eq!(f.mount.state_free_blocks(), free - 5);

    let f = full_image(false, 23);
    for block in 900..904 { f.mount.free_block(block).unwrap(); }
    let free = f.mount.state_free_blocks();
    let before = f.mount.extent_map(f.ino).unwrap();
    assert_eq!(f.mount.fallocate_inode(f.ino, 30*bs, 4*bs, true), Err(crate::MountError::NoSpace));
    assert_eq!(f.mount.state_free_blocks(), free);
    f.expect(&before);
}

#[test]
fn allocation_failure_survives_secondary_data_io_error() {
    let f = full_image(true, 23);
    let before = f.mount.extent_map(f.ino).unwrap();
    f.mount.fail_next_data_write_for_tests();
    let result = f.mount.convert_unwritten_range(f.ino, &[(11, 1)]);
    f.expect(&before);
    let bs = u64::from(f.mount.sb.block_size);
    let raw = crate::mount::read_byte_range_pub(&*f.mount.dev, 100 * bs, (3 * bs) as usize).unwrap();
    assert!(raw.iter().all(|&byte| byte == b'X'));
    assert_eq!(result, Err(crate::MountError::NoSpace));
}

#[test]
fn test_insert_extent_grow_and_merge_up() {
    let f = Image::new(&[], 28);
    let bs = u64::from(f.mount.sb.block_size);
    let add = |b: u32| insert_written(&f, b, u64::from(90 + b)).unwrap();
    let shape = || {
        let inode = f.mount.read_inode(f.ino).unwrap();
        let header = inode::parse_extent_header(&inode.i_block).unwrap();
        let first_key = if header.depth != 0 {
            inode::parse_extent_idx(&inode.i_block, &header, 0).map(|idx| idx.block)
        } else {
            None
        };
        (header.depth, header.entries, first_key)
    };
    for logical in [10, 14, 18, 22] {
        for b in logical..logical + 2 { add(b); }
    }
    assert_eq!(shape(), (0, 4, None));
    let free = f.mount.state_free_blocks();
    for b in 26..28 { add(b); }
    assert_eq!(shape(), (1, 1, Some(10)));
    assert_eq!(f.mount.state_free_blocks(), free - 3);
    for b in 8..10 { add(b); }
    assert_eq!(shape(), (1, 1, Some(8)));
    let free = f.mount.state_free_blocks();
    let sectors = f.mount.read_inode(f.ino).unwrap().i_blocks;
    for b in 12..14 { add(b); }
    assert_eq!(shape(), (0, 4, None));
    assert_eq!(f.mount.state_free_blocks(), free - 1);
    assert_eq!(f.mount.read_inode(f.ino).unwrap().i_blocks, sectors + bs / 512);
    for b in 16..18 { add(b); }
    f.expect(&[(8, 98, 12, false), (22, 112, 2, false), (26, 116, 2, false)]);
}


fn insert_written(f: &Image, logical: u32, physical: u64) -> Result<u32, crate::MountError> {
    f.mount.run_journaled(crate::JournalCredits::ZERO, |_| insert_on_handle(f, logical, physical))
}

fn insert_on_handle(f: &Image, logical: u32, physical: u64) -> Result<u32, crate::MountError> {
    let m = &f.mount;
    assert_eq!(m.set_assigned_blocks(physical, 1, true)?, 1);
    let (mut inode_bytes, offset) = m.read_inode_bytes(f.ino)?;
    let size = m.read_inode(f.ino)?.size;
    m.alloc_written_block_defer_with_charge(f.ino, &mut inode_bytes, offset, logical, size,
        Some(physical), m.sb.cluster_ratio, true)
}

#[test]
fn failed_merge_up_keeps_original_leaf_and_allocation_counts() {
    let runs = [
        (8, 98, 5, false), (14, 104, 2, false), (18, 108, 2, false),
        (22, 112, 2, false), (26, 116, 2, false),
    ];
    let f = Image::new(&runs, 28);
    let original = f.mount.read_inode(f.ino).unwrap();
    let free = f.mount.state_free_blocks();

    for fail in [Mount::fail_next_inode_write_for_tests, Mount::fail_next_free_block_for_tests] {
        f.mount.run_journaled(crate::JournalCredits::ZERO, |_| {
            fail(&f.mount);
            assert_eq!(insert_on_handle(&f, 13, 103), Err(crate::MountError::BlockIo));
            f.expect(&runs);
            let inode = f.mount.read_inode(f.ino)?;
            assert_eq!(inode.i_block, original.i_block);
            assert_eq!(inode.i_blocks, original.i_blocks);
            assert_eq!(f.mount.state_free_blocks(), free);
            Ok(())
        }).unwrap();
    }
    insert_written(&f, 13, 103).unwrap();
    f.expect(&[(8, 98, 8, false), (18, 108, 2, false), (22, 112, 2, false), (26, 116, 2, false)]);
    assert_eq!(f.mount.state_free_blocks(), free);
}

#[test]
fn failed_inode_publication_never_leaves_a_freed_data_block_in_a_reachable_leaf() {
    let runs = [(2, 100, 1, false), (4, 102, 1, false), (6, 104, 1, false),
                (8, 106, 1, false), (10, 108, 1, false)];
    let f = Image::new(&runs, 20);
    let free = f.mount.state_free_blocks();
    f.mount.begin_batch();
    f.mount.run_journaled(crate::JournalCredits::ZERO, |m| {
        let (mut raw, offset) = m.read_inode_bytes(f.ino)?;
        let size = m.read_inode(f.ino)?.size;
        assert_eq!(m.set_assigned_blocks(120, 1, true)?, 1);
        m.fail_next_inode_write_for_tests();
        assert_eq!(m.alloc_written_block_defer_with_charge(f.ino, &mut raw, offset,
            12, size, Some(120), m.sb.cluster_ratio, true), Err(crate::MountError::BlockIo));
        f.expect(&runs);
        assert_eq!(m.state_free_blocks(), free);
        Ok(())
    }).unwrap();
    f.mount.commit_batch().unwrap();
    f.expect(&runs);
}

#[test]
fn local_conversion_retains_unrelated_leaf_owners_and_bounds_dirty_metadata() {
    for buffered in [false, true] {
        let runs: Vec<Run> = (0..100).map(|i| (i * 10, 100 + u64::from(i) * 4, 3, true)).collect();
        let f = Image::new(&runs, 1000);
        let before = f.mount.read_inode(f.ino).unwrap();
        let h = inode::parse_extent_header(&before.i_block).unwrap();
        assert_eq!(h.depth, 1);
        assert!(h.entries >= 2);
        let first = inode::parse_extent_idx(&before.i_block, &h, 0).unwrap().leaf_lba();
        let untouched = f.mount.read_metadata_block(first).unwrap();
        let free = f.mount.state_free_blocks();
        let bs = u64::from(f.mount.sb.block_size);
        f.mount.begin_batch();
        if buffered { f.mount.write_at(f.ino, 991 * bs, &vec![b'Y'; bs as usize]).unwrap(); }
        else { f.mount.convert_unwritten_range(f.ino, &[(991, 1)]).unwrap(); }
        let after = f.mount.read_inode(f.ino).unwrap();
        assert_eq!(after.i_block, before.i_block, "conversion with leaf room keeps every external owner");
        assert_eq!(f.mount.read_metadata_block(first).unwrap(), untouched);
        assert_eq!(after.i_blocks, before.i_blocks);
        assert_eq!(f.mount.state_free_blocks(), free);
        assert_eq!(f.mount.state.lock().running_buffers.as_ref().unwrap().len(), 2,
            "one converted leaf plus inode, without allocator or unrelated leaves");
        f.mount.commit_batch().unwrap();
        let converted = if buffered { vec![(990, 496, 3, false)] }
            else { vec![(990, 496, 1, true), (991, 497, 1, false), (992, 498, 1, true)] };
        let expected: Vec<Run> = runs.iter().copied().take(99).chain(converted).collect();
        f.expect(&expected);
        let got = f.mount.read_file_block(&after, 991).unwrap();
        assert!(got.iter().all(|&byte| byte == if buffered { b'Y' } else { b'X' }));
    }
}

#[test]
fn full_external_leaf_zeroout_retains_the_unrelated_branch() {
    let runs: Vec<Run> = (0..100).map(|i| (i * 10, 100 + u64::from(i) * 4, 3, true)).collect();
    let f = Image::new(&runs, 1000);
    let before = f.mount.read_inode(f.ino).unwrap();
    let h = inode::parse_extent_header(&before.i_block).unwrap();
    let tail = inode::parse_extent_idx(&before.i_block, &h, h.entries - 1).unwrap().leaf_lba();
    let untouched = f.mount.read_metadata_block(tail).unwrap();
    while f.mount.alloc_block_nofail(0).is_ok() {}
    let free = f.mount.state_free_blocks();
    f.mount.begin_batch();
    f.mount.convert_unwritten_range(f.ino, &[(11, 1)]).unwrap();
    let after = f.mount.read_inode(f.ino).unwrap();
    assert_eq!(after.i_block, before.i_block);
    assert_eq!(after.i_blocks, before.i_blocks);
    assert_eq!(f.mount.state_free_blocks(), free);
    assert_eq!(f.mount.read_metadata_block(tail).unwrap(), untouched);
    assert_eq!(f.mount.state.lock().running_buffers.as_ref().unwrap().len(), 2);
    f.mount.commit_batch().unwrap();
    let mut expected = runs;
    expected[1].3 = false;
    f.expect(&expected);
    for logical in 10..13 {
        let bytes = f.mount.read_file_block(&after, logical).unwrap();
        assert!(bytes.iter().all(|&byte| byte == if logical == 11 { b'X' } else { 0 }));
    }
}
