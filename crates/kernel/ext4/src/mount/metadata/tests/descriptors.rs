use super::*;
use alloc::vec;
use block::{BlockDevice, BlockRequest, MemDisk};

fn mount() -> Mount {
    let image = include_bytes!("../../../../tests/mini.img");
    let disk = MemDisk::<sync::TaskList>::new(512, image.len() as u64 / 512);
    disk.submit_sync(&mut BlockRequest::new_write(0, (image.len() / 512) as u32, image.to_vec())).unwrap();
    Mount::open(disk).unwrap()
}

#[test]
fn descriptor_lookup_and_known_inode_work_are_independent_of_total_groups() {
    for groups in [1u32, 32, 96] {
        let mut m = mount();
        m.sb.blocks_count_lo = m.sb.first_data_block + groups * m.sb.blocks_per_group;
        let len = groups as usize * usize::from(m.sb.desc_size);
        m.state.lock().gdt_len = len;
        m.opts.lock().behaviour.inode_readahead_blks = 0;
        m.reset_metadata_read_count_for_tests();
        let descriptor = m.group_desc(0).unwrap();
        assert_eq!(m.metadata_read_count_for_tests(), 1);
        m.reset_metadata_read_count_for_tests();
        assert_eq!(m.read_inode(2).unwrap().ino, 2);
        assert_eq!(m.metadata_read_count_for_tests(), 2,
            "known inode needs one descriptor image and one inode-table image");
        m.reset_metadata_read_count_for_tests();
        let full = m.read_gdt_bytes().unwrap();
        assert_eq!(full.len(), len, "positive control retains table-sized copy");
        assert_eq!(m.metadata_read_count_for_tests() as usize, len.div_ceil(m.sb.block_size as usize));
        assert_eq!(descriptor, gdt::parse_descriptor(&full, 0, &m.sb).unwrap());
    }
}

#[test]
fn targeted_descriptor_matches_full_table_across_meta_bg_and_slot_layouts() {
    // Reader-layout fixture: publish descriptor blocks at the locations the
    // selected geometry defines. No fake descriptor/inode cache participates.
    for size in [32u16, 64, 128] {
        for meta in [false, true] {
            let mut m = mount();
            m.sb.desc_size = size;
            m.sb.blocks_per_group = 8;
            let groups = 3 * m.sb.block_size / u32::from(size);
            m.sb.blocks_count_lo = m.sb.first_data_block + groups * m.sb.blocks_per_group;
            if meta { m.sb.feature_incompat |= crate::superblock::INCOMPAT_META_BG; }
            else { m.sb.feature_incompat &= !crate::superblock::INCOMPAT_META_BG; }
            m.sb.first_meta_bg = 1;
            let len = groups as usize * usize::from(size);
            m.state.lock().gdt_len = len;
            let mut packed = vec![0; len];
            for group in 0..groups {
                let slot = &mut packed[group as usize * usize::from(size)..][..usize::from(size)];
                slot[8..12].copy_from_slice(&(100 + group).to_le_bytes());
                slot[gdt::GD_OFF_ITABLE_UNUSED_LO..gdt::GD_OFF_ITABLE_UNUSED_LO + 2]
                    .copy_from_slice(&(group as u16 + 7).to_le_bytes());
            }
            for (block, bytes) in packed.chunks(m.sb.block_size as usize).enumerate() {
                let offset = m.gdt_block_byte_offset(block as u32);
                m.dev.submit_sync(&mut BlockRequest::new_write(offset / 512,
                    (bytes.len() / 512) as u32, bytes.to_vec())).unwrap();
            }
            m.drop_metadata_cache_for_tests();
            let full = m.read_gdt_bytes().unwrap();
            assert_eq!(full, packed);
            for group in 0..groups {
                m.reset_metadata_read_count_for_tests();
                let (descriptor, unused) = m.group_desc_with_unused(group).unwrap();
                assert_eq!(m.metadata_read_count_for_tests(), 1);
                assert_eq!(descriptor, gdt::parse_descriptor(&full, group, &m.sb).unwrap());
                assert_eq!(unused, gdt::itable_unused(&full, group, &m.sb));
            }
            assert!(m.group_desc(groups).is_err());
        }
    }
}

#[test]
fn descriptor_readahead_bound_uses_same_running_image() {
    let m = mount();
    let mut table = m.read_gdt_bytes().unwrap();
    table[gdt::GD_OFF_ITABLE_UNUSED_LO..gdt::GD_OFF_ITABLE_UNUSED_LO + 2]
        .copy_from_slice(&11u16.to_le_bytes());
    m.begin_batch();
    m.run_journaled(crate::JournalCredits::new(table.len().div_ceil(m.sb.block_size as usize), 0), |m| m.metadata_write(m.gdt_byte_offset(), &table)).unwrap();
    let (descriptor, unused) = m.group_desc_with_unused(0).unwrap();
    assert_eq!(unused, 11);
    assert_eq!(descriptor, gdt::parse_descriptor(&table, 0, &m.sb).unwrap());
}

#[test]
fn published_superblock_bytes_are_the_only_live_geometry_owner() {
    let m = mount();
    let grown = m.sb.blocks_count() + u64::from(m.sb.blocks_per_group);
    let mut bytes = m.read_meta_byte_range(
        m.superblock_offset(), crate::superblock::SUPERBLOCK_LEN).unwrap();
    bytes[crate::superblock::SB_OFF_BLOCKS_LO..crate::superblock::SB_OFF_BLOCKS_LO + 4]
        .copy_from_slice(&(grown as u32).to_le_bytes());
    bytes[crate::superblock::SB_OFF_BLOCKS_HI..crate::superblock::SB_OFF_BLOCKS_HI + 4]
        .copy_from_slice(&((grown >> 32) as u32).to_le_bytes());
    crate::csum::stamp_superblock_csum(&m.sb, &mut bytes);

    m.begin_batch();
    m.run_journaled(crate::JournalCredits::new(1, 0), |m| {
        m.metadata_write(m.superblock_offset(), &bytes)
    }).unwrap();

    assert_eq!(m.blocks_count(), grown);
    assert_eq!(m.group_count(), m.sb.group_count() + 1);
    assert_eq!(m.sb.blocks_count() + u64::from(m.sb.blocks_per_group), grown,
        "the immutable format snapshot must not become a second mutable owner");
}
