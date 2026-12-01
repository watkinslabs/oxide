use super::group::{consume_group_prealloc_block, group_prealloc_order, group_prealloc_reserve_blocks, reinsert_group_preallocs,
            select_group_pa, trim_group_preallocations, release_group_prealloc_reservation, GroupPrealloc};
use super::inode::{consume_inode_pa_block, inode_pa_blocks, InodePrealloc};
use alloc::{vec, vec::Vec};

#[test]
fn inode_pa_can_serve_an_interior_logical_block() {
    let pa = InodePrealloc::new(100, vec![40, 41, 42, 43], 1);
    assert_eq!(inode_pa_blocks(&pa, 102, 2), Some(vec![42, 43]));
}

#[test]
fn inode_pa_stops_at_a_consumed_block() {
    let pa = InodePrealloc::new(100, vec![40, 41, 42], 1);
    pa.used[1].store(true, core::sync::atomic::Ordering::Release);
    assert_eq!(inode_pa_blocks(&pa, 100, 3), Some(vec![40]));
    assert_eq!(inode_pa_blocks(&pa, 101, 1), None);
    assert_eq!(inode_pa_blocks(&pa, 102, 1), Some(vec![42]));
}

#[test]
fn inode_pa_consumption_retires_the_complete_cluster() {
    let pa = InodePrealloc::new(100, (40..48).collect(), 4);
    assert!(consume_inode_pa_block(&pa, 100, 8, 41));
    assert_eq!(inode_pa_blocks(&pa, 100, 1), None);
    assert_eq!(inode_pa_blocks(&pa, 104, 4), Some((44..48).collect()));
}

#[test]
fn locality_pa_list_grows_to_eight_then_trims_to_five_largest() {
    let mut entries = (1..=8).map(|blocks| GroupPrealloc {
        blocks: vec![0; blocks], reserved: 0,
    }).collect();
    let removed = trim_group_preallocations(&mut entries);
    assert_eq!(entries.len(), 8);
    assert!(removed.is_empty());

    let mut entries = (1..=9).map(|blocks| GroupPrealloc {
        blocks: vec![0; blocks], reserved: 0,
    }).collect();
    let removed = trim_group_preallocations(&mut entries);
    assert_eq!(entries.len(), 5);
    assert_eq!(removed.len(), 4);
    assert!(!entries.iter().any(|pa| pa.blocks.len() <= 4));
    assert!(entries.iter().any(|pa| pa.blocks.len() == 9));
}

#[test]
fn locality_pa_order_matches_linux_fls_buckets() {
    assert_eq!(group_prealloc_order(0), 0);
    assert_eq!(group_prealloc_order(1), 0);
    assert_eq!(group_prealloc_order(2), 1);
    assert_eq!(group_prealloc_order(3), 1);
    assert_eq!(group_prealloc_order(4), 2);
    assert_eq!(group_prealloc_order(1023), 9);
    assert_eq!(group_prealloc_order(u32::MAX), 9);
}

#[test]
fn locality_pa_reserves_complete_clusters() {
    assert_eq!(group_prealloc_reserve_blocks(1, 8), 8);
    assert_eq!(group_prealloc_reserve_blocks(9, 8), 16);
}

#[test]
fn locality_pa_selection_uses_the_closest_physical_goal() {
    let entries = [
        GroupPrealloc { blocks: vec![100, 101, 102], reserved: 0 },
        GroupPrealloc { blocks: vec![180, 181, 182], reserved: 0 },
        GroupPrealloc { blocks: vec![140], reserved: 0 },
    ];
    assert_eq!(select_group_pa(&entries, 2, 171, 1).unwrap().blocks[0], 180);
    assert!(select_group_pa(&entries, 4, 171, 1).is_none());
}

#[test]
fn locality_pa_selection_skips_reserved_prefix_and_keeps_its_state() {
    let mut entries = vec![GroupPrealloc {
        blocks: (100..108).collect(), reserved: 4,
    }];
    assert_eq!(select_group_pa(&entries, 2, 102, 1).unwrap().blocks[4], 104);

    assert!(consume_group_prealloc_block(&mut entries, 101, 1));
    assert_eq!(entries[0].blocks, vec![100]);
    assert_eq!(entries[0].reserved, 1);
    assert_eq!(entries[1].blocks, vec![102, 103, 104, 105, 106, 107]);
    assert_eq!(entries[1].reserved, 2);
}

#[test]
fn locality_pa_abort_releases_busy_state_without_consuming_blocks() {
    let mut entries = vec![GroupPrealloc {
        blocks: vec![100, 101], reserved: 2,
    }];
    assert!(release_group_prealloc_reservation(&mut entries, 100));
    assert!(select_group_pa(&entries, 2, 100, 1).is_none());
    let free = select_group_pa(&entries, 1, 100, 1).unwrap();
    assert_eq!(free.blocks[free.reserved as usize], 100, "abort releases its own block, not another claim");
    let busy: Vec<_> = entries.iter().flat_map(|pa| pa.blocks[..pa.reserved as usize].iter().copied()).collect();
    assert_eq!(busy, vec![101]);
}

#[test]
fn locality_pa_consumption_preserves_contiguous_remaining_segments() {
    let mut entries = vec![
        GroupPrealloc { blocks: vec![100, 101, 102], reserved: 0 },
        GroupPrealloc { blocks: vec![200, 201, 202], reserved: 0 },
    ];
    assert!(consume_group_prealloc_block(&mut entries, 201, 1));
    assert_eq!(entries[0].blocks, vec![100, 101, 102]);
    assert_eq!(entries[1].blocks, vec![200]);
    assert_eq!(entries[2].blocks, vec![202]);
    assert!(!consume_group_prealloc_block(&mut entries, 999, 1));
}

#[test]
fn locality_pa_consumption_retires_the_complete_cluster() {
    let mut entries = vec![GroupPrealloc { blocks: (40..52).collect(), reserved: 6 }];
    assert!(consume_group_prealloc_block(&mut entries, 41, 4));
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].blocks, (44..52).collect::<Vec<_>>());
    assert_eq!(entries[0].reserved, 2);
}

#[test]
fn locality_pa_tail_is_rebucketed_after_consumption() {
    let mut source = vec![GroupPrealloc { blocks: (100..116).collect(), reserved: 0 }];
    assert!(consume_group_prealloc_block(&mut source, 100, 1));
    let mut map = alloc::collections::BTreeMap::new();
    reinsert_group_preallocs(&mut map, 0, 7, source);
    assert!(map.get(&(0, 7, 4)).is_none());
    assert_eq!(map.get(&(0, 7, 3)).unwrap()[0].blocks.len(), 15);
}

#[test]
fn locality_pa_abort_orders_preserve_other_live_claims() {
    for first in 0..3 {
        for second in 0..3 {
            if first == second { continue; }
            let mut entries = vec![GroupPrealloc { blocks: (100..106).collect(), reserved: 3 }];
            let mut expected = vec![100, 101, 102];
            for index in [first, second, 3 - first - second] {
                let block = 100 + index;
                assert!(release_group_prealloc_reservation(&mut entries, block));
                expected.retain(|&busy| busy != block);
                let mut busy: Vec<_> = entries.iter().flat_map(|pa|
                    pa.blocks[..pa.reserved as usize].iter().copied()).collect();
                busy.sort_unstable();
                assert_eq!(busy, expected, "releasing {block} cannot expose another live claim");
                let mut all: Vec<_> = entries.iter().flat_map(|pa| pa.blocks.iter().copied()).collect();
                all.sort_unstable();
                assert_eq!(all, (100..106).collect::<Vec<_>>());
                let selected = select_group_pa(&entries, 1, block, 1).unwrap();
                assert_eq!(selected.blocks[selected.reserved as usize], block);
            }
        }
    }
}

#[test]
fn locality_pa_mixed_finish_orders_preserve_exact_claims() {
    for first in 0..3 {
        for second in 0..3 {
            if first == second { continue; }
            for consumed in 0..8 {
                let mut entries = vec![GroupPrealloc { blocks: (100..106).collect(), reserved: 3 }];
                let mut expected_busy = vec![100, 101, 102];
                let mut expected_all: Vec<_> = (100..106).collect();
                for index in [first, second, 3 - first - second] {
                    let block = 100 + index;
                    if consumed & (1 << index) != 0 {
                        assert!(consume_group_prealloc_block(&mut entries, block, 1));
                        expected_all.retain(|&candidate| candidate != block);
                    } else { assert!(release_group_prealloc_reservation(&mut entries, block)); }
                    expected_busy.retain(|&candidate| candidate != block);
                    let mut busy: Vec<_> = entries.iter().flat_map(|pa| pa.blocks[..pa.reserved as usize].iter().copied()).collect();
                    let mut all: Vec<_> = entries.iter().flat_map(|pa| pa.blocks.iter().copied()).collect();
                    busy.sort_unstable(); all.sort_unstable();
                    assert_eq!(busy, expected_busy); assert_eq!(all, expected_all);
                }
            }
        }
    }
}
