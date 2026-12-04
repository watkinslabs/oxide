use super::{find_first_clear, group_first_block, init_block_bitmap_for_group};
use super::bitmap::blocks_in_group_sb;
use super::request::stream_goal_slot_with_slots;
use super::runs::{find_contiguous_run, find_goal_run};
use crate::{gdt, Mount, MountError, Superblock};

fn test_sb(blocks: u32, bpg: u32, ipg: u32, reserved_gdt: u16) -> Superblock {
    let mut b = [0u8; crate::superblock::SUPERBLOCK_LEN];
    b[0x00..0x04].copy_from_slice(&(ipg * 2).to_le_bytes());
    b[0x04..0x08].copy_from_slice(&blocks.to_le_bytes());
    b[0x14..0x18].copy_from_slice(&1u32.to_le_bytes());
    b[0x18..0x1C].copy_from_slice(&0u32.to_le_bytes());
    b[0x1C..0x20].copy_from_slice(&0u32.to_le_bytes());
    b[0x20..0x24].copy_from_slice(&bpg.to_le_bytes());
    b[0x24..0x28].copy_from_slice(&bpg.to_le_bytes());
    b[0x28..0x2C].copy_from_slice(&ipg.to_le_bytes());
    b[0x38..0x3A].copy_from_slice(&crate::superblock::EXT4_SUPER_MAGIC.to_le_bytes());
    b[0x4C..0x50].copy_from_slice(&1u32.to_le_bytes());
    b[0x54..0x58].copy_from_slice(&11u32.to_le_bytes());
    b[0x58..0x5A].copy_from_slice(&256u16.to_le_bytes());
    b[0x60..0x64].copy_from_slice(&crate::superblock::INCOMPAT_EXTENTS.to_le_bytes());
    b[0x64..0x68].copy_from_slice(&crate::superblock::RO_COMPAT_SPARSE_SUPER.to_le_bytes());
    b[crate::superblock::SB_OFF_RESERVED_GDT_BLOCKS..crate::superblock::SB_OFF_RESERVED_GDT_BLOCKS + 2]
        .copy_from_slice(&reserved_gdt.to_le_bytes());
    Superblock::parse(&b).unwrap()
}

fn put_desc(gdt_buf: &mut [u8], n: usize, bbm: u32, ibm: u32, it: u32, flags: u16) {
    let off = n * 32;
    gdt_buf[off..off + 4].copy_from_slice(&bbm.to_le_bytes());
    gdt_buf[off + 4..off + 8].copy_from_slice(&ibm.to_le_bytes());
    gdt_buf[off + 8..off + 12].copy_from_slice(&it.to_le_bytes());
    gdt_buf[off + gdt::GD_OFF_FLAGS..off + gdt::GD_OFF_FLAGS + 2].copy_from_slice(&flags.to_le_bytes());
}

fn bit_set(bitmap: &[u8], bit: usize) -> bool {
    bitmap[bit >> 3] & (1u8 << (bit & 7)) != 0
}

#[test]
fn first_clear_in_full_byte_returns_none() {
    assert_eq!(find_first_clear(&[0xFF; 4], 32), None);
}

#[test]
fn first_clear_picks_lsb_first() {
    // byte 0 = 0b00000110 (bits 1,2 set) → first clear is bit 0
    assert_eq!(find_first_clear(&[0b0000_0110, 0xFF], 16), Some(0));
    // byte 0 = 0xFF, byte 1 = 0xFE → first clear is bit 8
    assert_eq!(find_first_clear(&[0xFF, 0xFE], 16), Some(8));
}

#[test]
fn first_clear_respects_max_bits_tail() {
    // 12 bits total. byte 0 full, byte 1 = 0b0000_0001 (bit 0 set).
    // Tail covers bits 8..12 (lower nibble of byte 1). bit 8 is set;
    // bit 9 is clear → 9.
    assert_eq!(find_first_clear(&[0xFF, 0b0000_0001], 12), Some(9));
    // All 12 bits set in lower nibble → None even though high
    // nibble has clears (those are out of range).
    assert_eq!(find_first_clear(&[0xFF, 0b0000_1111], 12), None);
}

#[test]
fn contiguous_run_requires_every_bit_and_stays_in_the_bitmap() {
    let bitmap = [0b0000_0011, 0b0001_0000];
    assert_eq!(find_contiguous_run(&bitmap, 16, 3, 0, None, 10, 200), Some(13));
    assert_eq!(find_contiguous_run(&bitmap, 8, 7, 0, None, 10, 200), None,
               "a used bit breaks the requested run");
    assert_eq!(find_contiguous_run(&bitmap, 16, 17, 0, None, 10, 200), None,
               "a request past the bitmap is not free");
}

#[test]
fn contiguous_run_prefers_the_smallest_sufficient_free_extent() {
    // Free runs are [2, 6) and [7, 10). For a three-block request Linux's
    // best-found policy chooses the exact-sized second run, not first-fit.
    let bitmap = [0b0100_0011, 0b0000_0000];
    assert_eq!(find_contiguous_run(&bitmap, 10, 3, 0, None, 10, 200), Some(7));
}

#[test]
fn contiguous_run_honors_linux_satisfied_scan_limit() {
    // Linux accepts a satisfied candidate after ten extents. A later,
    // smaller extent must not turn this into an unbounded best-fit search.
    let mut bitmap = alloc::vec![0xffu8; 512];
    let mut cursor = 0usize;
    for len in 4..=14 {
        for bit in cursor..cursor + len { bitmap[bit >> 3] &= !(1 << (bit & 7)); }
        cursor += len + 1;
    }
    // Eleventh extent: smaller than every extent considered by the limit.
    for bit in cursor..cursor + 3 { bitmap[bit >> 3] &= !(1 << (bit & 7)); }
    assert_eq!(find_contiguous_run(&bitmap, (cursor + 3) as u32, 2, 0, None, 10, 200), Some(0));
}

#[test]
fn contiguous_run_counts_short_extents_toward_the_maximum() {
    let bitmap = [0b1111_0010];
    assert_eq!(find_contiguous_run(&bitmap, 4, 2, 0, None, 10, 0), None);
    assert_eq!(find_contiguous_run(&bitmap, 4, 2, 0, None, 10, 1), Some(2));
}

#[test]
fn goal_run_is_used_only_when_the_requested_extent_is_free() {
    let bitmap = [0b0000_0011, 0b0000_0000];
    assert_eq!(find_goal_run(&bitmap, 16, 3, 0, 4, 0), Some(4));
    assert_eq!(find_goal_run(&bitmap, 16, 3, 0, 1, 0), None,
        "a used goal cannot bypass the normal scan");
    assert_eq!(find_goal_run(&bitmap, 16, 3, 0, 4, 4), Some(4));
    assert_eq!(find_goal_run(&bitmap, 16, 8, 0, 4, 8), None,
        "a stripe-sized request keeps its physical alignment");
    assert_eq!(find_goal_run(&bitmap, 16, 9, 0, 4, 8), Some(4),
        "larger requests may use an exact free goal without stripe alignment");
}

#[test]
fn first_clear_zero_max() {
    assert_eq!(find_first_clear(&[0x00; 4], 0), None);
}

#[test]
fn stream_goal_hash_uses_linux_slot_geometry() {
    assert_eq!(stream_goal_slot_with_slots(17, 1), 0);
    assert_eq!(stream_goal_slot_with_slots(17, 4), 1);
    assert_eq!(stream_goal_slot_with_slots(17, 0), 0);
}

#[test]
fn block_uninit_bitmap_marks_backup_and_flex_metadata() {
    let sb = test_sb(16_384, 8192, 64, 2);
    let first1 = group_first_block(&sb, 1) as u32;
    let mut gdt_buf = alloc::vec![0u8; 64];
    put_desc(&mut gdt_buf, 0, 10, 11, 12, 0);
    put_desc(&mut gdt_buf, 1, first1 + 100, first1 + 101, first1 + 102, gdt::EXT4_BG_BLOCK_UNINIT);
    let bm = init_block_bitmap_for_group(&sb, &gdt_buf, 1).unwrap();
    for bit in 0..4 {
        assert!(bit_set(&bm, bit), "backup super/GDT/reserved bit {bit} must be used");
    }
    assert!(bit_set(&bm, 100), "block bitmap must be used");
    assert!(bit_set(&bm, 101), "inode bitmap must be used");
    for bit in 102..118 {
        assert!(bit_set(&bm, bit), "inode table bit {bit} must be used");
    }
    assert_eq!(find_first_clear(&bm, blocks_in_group_sb(&sb, 1)), Some(4));
}

#[test]
fn block_uninit_bitmap_marks_last_group_tail_used() {
    let sb = test_sb(8192 + 102, 8192, 64, 0);
    let first1 = group_first_block(&sb, 1) as u32;
    let mut gdt_buf = alloc::vec![0u8; 64];
    put_desc(&mut gdt_buf, 0, 10, 11, 12, 0);
    put_desc(&mut gdt_buf, 1, first1 + 10, first1 + 11, first1 + 12, gdt::EXT4_BG_BLOCK_UNINIT);
    let bm = init_block_bitmap_for_group(&sb, &gdt_buf, 1).unwrap();
    assert!(!bit_set(&bm, 100), "last real block remains allocatable unless metadata owns it");
    assert!(bit_set(&bm, 101), "tail bit past group end must be used");
    assert_eq!(find_first_clear(&bm, sb.blocks_per_group), Some(2));
}

#[test]
fn bigalloc_uninit_bitmap_indexes_clusters_not_blocks() {
    let mut bytes = [0u8; crate::superblock::SUPERBLOCK_LEN];
    bytes[0x04..0x08].copy_from_slice(&32768u32.to_le_bytes());
    bytes[0x18..0x1c].copy_from_slice(&2u32.to_le_bytes());
    bytes[0x1c..0x20].copy_from_slice(&5u32.to_le_bytes());
    bytes[0x20..0x24].copy_from_slice(&32768u32.to_le_bytes());
    bytes[0x24..0x28].copy_from_slice(&4096u32.to_le_bytes());
    bytes[0x28..0x2c].copy_from_slice(&64u32.to_le_bytes());
    bytes[0x38..0x3a].copy_from_slice(&crate::superblock::EXT4_SUPER_MAGIC.to_le_bytes());
    bytes[0x4c..0x50].copy_from_slice(&1u32.to_le_bytes());
    bytes[0x54..0x58].copy_from_slice(&11u32.to_le_bytes());
    bytes[0x58..0x5a].copy_from_slice(&256u16.to_le_bytes());
    bytes[0x60..0x64].copy_from_slice(&crate::superblock::INCOMPAT_EXTENTS.to_le_bytes());
    bytes[0x64..0x68].copy_from_slice(&crate::superblock::RO_COMPAT_BIGALLOC.to_le_bytes());
    let sb = Superblock::parse(&bytes).unwrap();
    let mut gdt_buf = alloc::vec![0u8; 32];
    put_desc(&mut gdt_buf, 0, 80, 88, 96, gdt::EXT4_BG_BLOCK_UNINIT);
    let bm = init_block_bitmap_for_group(&sb, &gdt_buf, 0).unwrap();
    assert!(bit_set(&bm, 10), "block bitmap block 80 belongs to cluster 10");
    assert!(bit_set(&bm, 11), "inode bitmap block 88 belongs to cluster 11");
    assert!(bit_set(&bm, 12), "inode table block 96 belongs to cluster 12");
    assert!(!bit_set(&bm, 80), "physical block numbers are not bitmap indexes");
    assert!(bit_set(&bm, 4096), "tail after clusters_per_group is unavailable");
}

#[test]
fn allocator_prepares_bitmap_descriptor_and_free_count_before_publication() {
    use block::{BlockDevice, BlockOp, BlockRequest, MemDisk};

    let bytes = include_bytes!("../../../tests/mini.img");
    let disk = MemDisk::<sync::TaskList>::new(512, bytes.len() as u64 / 512);
    disk.submit_sync(&mut BlockRequest {
        op: BlockOp::Write, start_block: 0, len_blocks: (bytes.len() / 512) as u32,
        buffer: bytes.to_vec(), ..Default::default()
    }).unwrap();
    let mount = Mount::open(disk.clone()).unwrap();
    let group = mount.group_desc(0).unwrap();
    let bitmap = |m: &Mount| m.read_metadata_block(group.block_bitmap).unwrap();
    let snapshot = |m: &Mount| (m.state_free_blocks(), m.group_desc(0).unwrap().free_clusters_count, bitmap(m));
    let original = snapshot(&mount);
    let inode_snapshot = |m: &Mount| {
        (m.state_free_inodes(), m.group_desc(0).unwrap().free_inodes_count,
         m.read_metadata_block(group.inode_bitmap).unwrap())
    };
    let original_inodes = inode_snapshot(&mount);
    let ino = (mount.sb.first_ino..=mount.sb.inodes_count).find(|&n| !mount.inode_allocated(n).unwrap()).unwrap();
    mount.begin_batch();
    mount.run_journaled(crate::JournalCredits::new(4, 0), |handle| {
        for index in 0..3 {
            handle.fail_metadata_write_after_for_tests(index);
            assert_eq!(handle.try_alloc_run_in_group_reserved(
                0, 1, None, None, false, None, false, handle.sb.blocks_count()),
                Err(MountError::BlockIo));
            assert_eq!(snapshot(handle), original);
            handle.fail_metadata_write_after_for_tests(index);
            assert_eq!(handle.claim_replayed_inode(ino, true), Err(MountError::BlockIo));
            assert_eq!(inode_snapshot(handle), original_inodes);
        }
        Ok(())
    }).unwrap();
    mount.commit_batch().unwrap();
    let reopened = Mount::open(disk).unwrap();
    assert_eq!(snapshot(&reopened), original);
    assert_eq!(inode_snapshot(&reopened), original_inodes);
}

#[test]
fn packed_free_orders_match_independent_bit_oracle_across_word_boundaries() {
    let mut seed = 0x5a3c_07e9u32;
    for bits in [0, 1, 7, 8, 9, 31, 63, 64, 65, 127, 128, 129, 257] {
        for pattern in 0..40 {
            let mut bytes = alloc::vec![0u8; (bits as usize + 7) / 8];
            for byte in &mut bytes {
                seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
                *byte = match pattern { 0 => 0, 1 => 0xff, 2 => 0x55, 3 => 0x80, _ => (seed >> 24) as u8 };
            }
            let (mut run, mut largest, mut free, mut fragments) = (0u32, 0u32, 0u32, 0u32);
            for bit in 0..bits {
                if bytes[bit as usize / 8] & (1 << (bit % 8)) == 0 {
                    if run == 0 { fragments += 1; }
                    run += 1; free += 1; largest = largest.max(run);
                } else { run = 0; }
            }
            let expected = if fragments == 0 { (None, None) } else {
                (Some(largest.ilog2() as u8), Some(super::scan::fragment_order_for_len(free / fragments)))
            };
            assert_eq!(super::scan::free_space_orders(&bytes, bits), expected, "bits={bits} pattern={pattern}");
        }
    }
}

#[test]
fn metadata_only_commit_preserves_loaded_allocation_indexes_in_both_modes() {
    use block::{BlockDevice, BlockRequest, MemDisk};
    for image in [include_bytes!("../../../tests/mini.img").as_slice(),
        include_bytes!("../../../tests/mini-j.img").as_slice()] {
        for batch in [false, true] {
            let disk = MemDisk::<sync::TaskList>::new(512, image.len() as u64 / 512);
            disk.submit_sync(&mut BlockRequest::new_write(0, image.len() as u32 / 512, image.to_vec())).unwrap();
            let options = crate::mount_opts::Ext4Behaviour {
                mb_optimize_scan: Some(true), prefetch_block_bitmaps: true, ..Default::default()
            };
            let mount = Mount::open_with_behaviour(disk, true, options, false).unwrap();
            let snapshot = || {
                let state = mount.state.lock();
                (state.group_free_order.clone(), state.group_free_order_index.clone(),
                 state.group_avg_fragment_order.clone(), state.group_avg_fragment_index.clone())
            };
            let before = snapshot();
            assert!(!before.0.is_empty());
            if batch { mount.begin_batch(); }
            mount.run_journaled(crate::JournalCredits::new(1, 0), |mount| {
                let (mut bytes, _) = mount.read_inode_bytes(2)?;
                bytes[2..4].copy_from_slice(&319u16.to_le_bytes());
                mount.write_inode_bytes(2, &bytes)
            }).unwrap();
            if batch { mount.commit_batch().unwrap(); }
            assert_eq!(snapshot(), before, "unrelated metadata must not rebuild every group");
            assert_eq!(mount.read_inode(2).unwrap().uid, 319);
        }
    }
}

fn bitmap_summary(mount: &Mount, group: u32) -> (Option<u8>, Option<u8>) {
    let bitmap = mount.allocation_bitmap_snapshot(group).unwrap();
    super::scan::free_space_orders(&bitmap, mount.sb.clusters_in_group(group))
}

fn assert_group_summary_matches_bitmap(mount: &Mount, group: u32) {
    let expected = bitmap_summary(mount, group);
    let state = mount.state.lock();
    assert_eq!(state.group_free_order.get(&group).copied(), expected.0);
    assert_eq!(state.group_avg_fragment_order.get(&group).copied(), expected.1);
    for (&order, groups) in &state.group_free_order_index {
        assert_eq!(groups.contains(&group), expected.0 == Some(order), "largest order {order}");
    }
    for (&order, groups) in &state.group_avg_fragment_index {
        assert_eq!(groups.contains(&group), expected.1 == Some(order), "average order {order}");
    }
}

fn assert_group_summary_invalidated(mount: &Mount, group: u32) {
    let state = mount.state.lock();
    assert!(!state.group_free_order.contains_key(&group));
    assert!(!state.group_avg_fragment_order.contains_key(&group));
    assert!(state.group_free_order_index.values().all(|groups| !groups.contains(&group)));
    assert!(state.group_avg_fragment_index.values().all(|groups| !groups.contains(&group)));
}

#[test]
fn allocation_and_free_keep_bitmap_derived_indexes_exact() {
    use block::{BlockDevice, BlockRequest, MemDisk};
    let image = include_bytes!("../../../tests/mini-j.img");
    let disk = MemDisk::<sync::TaskList>::new(512, image.len() as u64 / 512);
    disk.submit_sync(&mut BlockRequest::new_write(0, image.len() as u32 / 512, image.to_vec())).unwrap();
    let options = crate::mount_opts::Ext4Behaviour {
        mb_optimize_scan: Some(true), prefetch_block_bitmaps: true, ..Default::default()
    };
    let mount = Mount::open_with_behaviour(disk, true, options, false).unwrap();
    mount.prefetch_block_bitmaps().unwrap();
    let group = *mount.state.lock().group_free_order.keys().next().unwrap();
    assert_group_summary_matches_bitmap(&mount, group);
    let initial = bitmap_summary(&mount, group);
    let mut allocated = alloc::vec::Vec::new();
    let mut crossed_order_boundary = false;
    for _ in 0..128 {
        let blocks = mount.try_alloc_run_in_group_reserved(
            group, 8, None, None, false, None, true, mount.sb.blocks_count())
            .unwrap().unwrap();
        assert_eq!(blocks.len(), 8);
        allocated.extend(blocks);
        crossed_order_boundary |= bitmap_summary(&mount, group) != initial;
        assert_group_summary_matches_bitmap(&mount, group);
        if crossed_order_boundary { break; }
    }
    assert!(crossed_order_boundary, "test image must exercise an order-index transition");
    for block in allocated.into_iter().rev() {
        mount.free_block(block).unwrap();
        assert_group_summary_invalidated(&mount, group);
        mount.prefetch_block_bitmaps().unwrap();
        assert_group_summary_matches_bitmap(&mount, group);
    }
}

/// A bitmap writer publishes the bitmap and its descriptor checksum as two
/// metadata writes under the group owner. Allocator prefetch observing the
/// pair between those writes must wait for the owner, not report a checksum
/// failure (the SMP allocation failure that surfaced as writeback EIO).
#[test]
fn allocator_prefetch_waits_for_group_owner_between_bitmap_and_descriptor() {
    use block::{BlockDevice, BlockRequest, MemDisk};
    let image = include_bytes!("../../../tests/mini.img");
    let disk = MemDisk::<sync::TaskList>::new(512, image.len() as u64 / 512);
    disk.submit_sync(&mut BlockRequest::new_write(0, image.len() as u32 / 512, image.to_vec())).unwrap();
    let options = crate::mount_opts::Ext4Behaviour {
        mb_optimize_scan: Some(true), prefetch_block_bitmaps: true, ..Default::default()
    };
    let mount = Mount::open_with_behaviour(disk, true, options, false).unwrap();
    assert!(mount.sb.has_metadata_csum(), "the race is only observable through a bitmap checksum");
    let descriptors = mount.read_gdt_bytes().unwrap();
    let group = (0..mount.sb.group_count()).find(|&g| !gdt::block_uninit(&descriptors, g, &mount.sb)).unwrap();
    let off = gdt::parse_descriptor(&descriptors, group, &mount.sb).unwrap().block_bitmap * u64::from(mount.sb.block_size);
    let original = mount.read_meta_byte_range(off, mount.sb.block_size as usize).unwrap();
    let bit = find_first_clear(&original, mount.sb.clusters_in_group(group)).unwrap() as usize;
    let mut torn = original.clone();
    torn[bit / 8] |= 1 << (bit % 8);
    mount.set_mb_prefetch(1);
    let lock = mount.group_lock(group);
    // SAFETY: hosted test thread, no spinlock held; stands in for a bitmap writer.
    let owner = unsafe { lock.lock() };
    mount.run_journaled(crate::JournalCredits::new(1, 0), |m| m.metadata_write(off, &torn)).unwrap();
    std::thread::scope(|scope| {
        let prefetch = scope.spawn(|| mount.prefetch_allocator_bitmaps(group));
        std::thread::sleep(std::time::Duration::from_millis(200));
        mount.run_journaled(crate::JournalCredits::new(1, 0), |m| m.metadata_write(off, &original)).unwrap();
        drop(owner);
        assert_eq!(prefetch.join().unwrap(), Ok(1), "prefetch read a bitmap/descriptor pair mid-update");
    });
}
