//! Ordinary metadata-zone cases from Linux fs/ext4/block_validity-test.c.

use block::{BlockDevice, BlockOp, BlockRequest, MemDisk};
use sync::TaskList;
use crate::superblock::{INCOMPAT_64BIT, INCOMPAT_FLEX_BG, RO_COMPAT_SPARSE_SUPER};
use crate::Mount;
use super::build_system_zones;

const IMAGE: &[u8] = include_bytes!("../../tests/mini.img");
const GROUPS: [(u64, u64, u64); 4] = [
    (5, 6, 7), (1029, 1030, 1031), (2049, 2050, 2051), (3077, 3078, 3079),
];

fn disk_mount(image: &[u8]) -> Mount {
    let sectors = image.len() / 512;
    let disk = MemDisk::<TaskList>::new(512, sectors as u64);
    disk.submit_sync(&mut BlockRequest { op: BlockOp::Write, start_block: 0,
        len_blocks: sectors as u32, buffer: image.to_vec(), ..Default::default() }).unwrap();
    Mount::open(disk).unwrap()
}

fn four_groups(groups: [(u64, u64, u64); 4]) -> Mount {
    let mut mount = disk_mount(IMAGE);
    let superblock_offset = mount.superblock_offset();
    let sb = &mut mount.sb;
    sb.first_data_block = 1;
    sb.block_size = 1024;
    sb.blocks_per_group = 1024;
    sb.blocks_count_lo = 4097;
    sb.blocks_count_hi = 0;
    sb.inodes_per_group = 32;
    sb.inode_size = 256;
    sb.feature_ro_compat = RO_COMPAT_SPARSE_SUPER;
    sb.feature_incompat = INCOMPAT_64BIT | INCOMPAT_FLEX_BG;
    sb.reserved_gdt_blocks = 2;
    sb.desc_size = 64;
    let mut descriptors = [0u8; 4 * 64];
    for (descriptor, (bitmap, inode_bitmap, table)) in descriptors.chunks_exact_mut(64).zip(groups) {
        for (offset, block) in [(0, bitmap), (4, inode_bitmap), (8, table)] {
            descriptor[offset..offset + 4].copy_from_slice(&(block as u32).to_le_bytes());
            descriptor[32 + offset..36 + offset].copy_from_slice(&((block >> 32) as u32).to_le_bytes());
        }
    }
    mount.system_zones = build_system_zones(sb, superblock_offset, &descriptors);
    let format = mount.sb;
    mount.metadata_modify_ranges(&[(superblock_offset, crate::superblock::SUPERBLOCK_LEN)],
        |_, bytes| {
            bytes[crate::superblock::SB_OFF_BLOCKS_LO..crate::superblock::SB_OFF_BLOCKS_LO + 4]
                .copy_from_slice(&format.blocks_count_lo.to_le_bytes());
            bytes[crate::superblock::SB_OFF_BLOCKS_HI..crate::superblock::SB_OFF_BLOCKS_HI + 4]
                .copy_from_slice(&format.blocks_count_hi.to_le_bytes());
            crate::csum::stamp_superblock_csum(&format, bytes);
            Ok(())
        }).unwrap();
    mount
}

fn expect_ranges(mount: &Mount, ranges: &[(u64, u64, bool)]) {
    let zones = if mount.behaviour().block_validity { mount.system_zones.as_slice() } else { &[] };
    for &(start, count, expected) in ranges {
        assert_eq!(super::range_allowed(zones, mount.sb.first_data_block,
            mount.sb.blocks_count(), start, count), expected,
            "start={start} count={count}");
    }
}

#[test]
fn lifecycle_changes_zone_checks_but_retains_geometry() {
    let mount = four_groups(GROUPS);
    // Oxide retains its immutable zone vector and toggles consultation of it.
    // Linux releases and republishes the tree through RCU.
    for enabled in [false, true, false, false] {
        let mut opts = mount.opts();
        opts.behaviour.block_validity = enabled;
        mount.set_opts(opts);
        expect_ranges(&mount, &[(5, 1, !enabled), (1, 1, false), (15, 1, true)]);
    }
}

#[test]
fn multigroup_sparse_super_and_flex_bg_placements() {
    let mut groups = GROUPS;
    groups[2] = (20, 22, 30);
    let mount = four_groups(groups);
    expect_ranges(&mount, &[
        (2,1,false), (14,1,false), (15,5,true), (20,1,false), (21,1,true),
        (22,1,false), (23,7,true), (30,1,false), (37,1,false), (38,10,true),
        (1024,1,true), (1025,1,false), (1038,1,false), (1039,1,true),
        (2049,1024,true), (3073,1,false), (3086,1,false), (3087,10,true),
    ]);
}

#[test]
fn adjacent_and_bridging_metadata_keep_their_64bit_boundaries() {
    let high = (1u64 << 33) + 100;
    let mut groups = GROUPS;
    groups[0] = (5, 14, 6);
    groups[2] = (2100, 2099, 2110);
    groups[3] = (high, high + 9, high + 1);
    let mut mount = four_groups(groups);
    // Linux's fixture keeps four descriptors while extending the address limit.
    let limit = high + 512;
    mount.sb.blocks_count_lo = limit as u32;
    mount.sb.blocks_count_hi = (limit >> 32) as u32;
    expect_ranges(&mount, &[
        (5,1,false), (6,1,false), (13,1,false), (14,1,false), (15,1,true),
        (2098,1,true), (2099,1,false), (2100,1,false), (2101,9,true),
        (2110,8,false), (2118,1,true), (high-1,1,true), (high,1,false),
        (high+5,1,false), (high+9,1,false), (high+10,4,true),
    ]);
}

#[test]
fn ten_half_open_interval_overlaps() {
    let mut groups = GROUPS;
    groups[2] = (2049, 2050, 50);
    expect_ranges(&four_groups(groups), &[
        (46,4,true), (58,4,true), (50,1,false), (54,1,false), (57,1,false),
        (47,4,false), (57,4,false), (52,3,false), (50,8,false), (45,20,false),
    ]);
}

#[test]
fn journal_extent_owner_separates_journal_and_regular_data() {
    let mount = disk_mount(include_bytes!("../../tests/mini-j.img"));
    let journal = mount.read_inode(mount.sb.journal_inum).unwrap();
    let journal_runs = mount.collect_inode_phys_extents(&journal).unwrap();
    assert!(!journal_runs.is_empty());
    for run in journal_runs {
        assert!(mount.check_inode_blocks(run.phys, u64::from(run.len)).is_err());
    }
    let directory = mount.read_inode(crate::superblock::EXT4_ROOT_INO).unwrap();
    let (start, count) = mount.resolve_pblock_run(&directory, 0).unwrap();
    assert!(mount.check_inode_blocks(start, u64::from(count)).is_ok());
}

#[test]
fn ordinary_direct_block_references_and_sparse_slots() {
    let mount = four_groups(GROUPS);
    let mut inode = crate::inode::Inode::parse(&[0;256], &mount.sb).unwrap();
    for pointers in [&[0u32, 0, 0, 0][..], &[0, 15, 0, 1039, 4096][..]] {
        for (slot, &block) in pointers.iter().enumerate() {
            inode.i_block[slot * 4..slot * 4 + 4].copy_from_slice(&block.to_le_bytes());
        }
        for (slot, &block) in pointers.iter().enumerate() {
            let resolved = mount.resolve_pblock(&inode, slot as u32);
            if block == 0 {
                assert!(matches!(resolved, Err(crate::MountError::NotFound)));
            } else {
                assert_eq!(resolved.unwrap(), u64::from(block));
            }
        }
    }
}

#[test]
fn ordinary_indirect_references_cover_middle_and_final_slots() {
    let mount = four_groups(GROUPS);
    let mut inode = crate::inode::Inode::parse(&[0;256], &mount.sb).unwrap();
    let table_block = 1000u32;
    let mut table = alloc::vec![0u8; mount.sb.block_size as usize];
    let slots = [(0, 15u32), (128, 1039), (255, 4096)];
    for (slot, block) in slots {
        table[slot * 4..slot * 4 + 4].copy_from_slice(&block.to_le_bytes());
    }
    // A regular metadata block on this isolated in-memory device.
    mount.dev.submit_sync(&mut BlockRequest { op: BlockOp::Write,
        start_block: u64::from(table_block) * 2, len_blocks: 2, buffer: table,
        ..Default::default() }).unwrap();
    inode.i_block[0..4].copy_from_slice(&15u32.to_le_bytes());
    inode.i_block[44..48].copy_from_slice(&20u32.to_le_bytes());
    inode.i_block[48..52].copy_from_slice(&table_block.to_le_bytes());
    assert_eq!(mount.resolve_pblock(&inode, 0).unwrap(), 15);
    assert_eq!(mount.resolve_pblock(&inode, 11).unwrap(), 20);
    for (slot, block) in slots {
        assert_eq!(mount.resolve_pblock(&inode, 12 + slot as u32).unwrap(), u64::from(block));
    }
}
