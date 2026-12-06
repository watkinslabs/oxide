//! Allocator contract (`31f§4`): first id, granule, shared space, low-bit
//! lookup, FIFO reuse only after the threshold.

use super::table::*;

#[test]
fn ids_start_at_the_first_index_and_step_by_the_granule() {
    let mut t = CidTable::new();
    let a = t.alloc(Some('p')).unwrap();
    let b = t.alloc(Some('t')).unwrap();
    assert_eq!(a, FIRST_INDEX * CID_GRANULE);
    assert_eq!(b, a + CID_GRANULE);
    assert_eq!(a & 3, 0);
    assert_eq!(b & 3, 0);
}

#[test]
fn a_lookup_ignores_the_low_two_bits() {
    let mut t = CidTable::new();
    let id = t.alloc(Some(7u8)).unwrap();
    for low in 0..CID_GRANULE { assert_eq!(t.get(id | low), Some(&7)); }
    assert_eq!(t.get(id + CID_GRANULE), None, "never allocated");
    assert_eq!(t.get(0), None);
    assert_eq!(t.get(FIRST_INDEX * CID_GRANULE - CID_GRANULE), None, "below the first id");
}

#[test]
fn a_reserved_id_resolves_only_once_bound() {
    let mut t = CidTable::new();
    let id = t.alloc(None).unwrap();
    assert_eq!(t.get(id), None);
    assert!(t.bind(id, 5u8));
    assert_eq!(t.get(id), Some(&5));
    assert_eq!(t.free(id), Some(5));
    assert!(!t.bind(id, 6), "a freed id cannot be bound");
    assert_eq!(t.get(id), None);
}

#[test]
fn a_freed_id_is_not_reused_while_the_table_can_grow() {
    let mut t = CidTable::new();
    let first = t.alloc(Some(0u32)).unwrap();
    t.free(first);
    for n in 1..2000u32 { assert_ne!(t.alloc(Some(n)).unwrap(), first, "id {n} reused a freed slot early"); }
}

#[test]
fn reuse_waits_for_the_threshold_then_takes_the_oldest_free_slot() {
    let mut t = CidTable::new();
    let ids: alloc::vec::Vec<u32> = (0..512u32).map(|n| t.alloc(Some(n)).unwrap()).collect();
    for id in &ids[..=REUSE_THRESHOLD as usize] { t.free(*id); }
    assert_eq!(t.alloc(Some(9999)).unwrap(), ids[0], "full table, threshold met: oldest free first");
    assert_eq!(t.alloc(Some(9998)).unwrap(), ids[1], "FIFO order");
    assert_eq!(t.alloc(Some(9997)).unwrap(), (FIRST_INDEX + 512) * CID_GRANULE, "below the threshold again: grow");
    assert_eq!(t.live(), 512 - REUSE_THRESHOLD - 1 + 3);
}

#[test]
fn below_the_threshold_a_full_table_grows_instead() {
    let mut t = CidTable::new();
    let ids: alloc::vec::Vec<u32> = (0..512u32).map(|n| t.alloc(Some(n)).unwrap()).collect();
    for id in &ids[..(REUSE_THRESHOLD - 1) as usize] { t.free(*id); }
    let next = t.alloc(Some(1)).unwrap();
    assert_eq!(next, (FIRST_INDEX + 512) * CID_GRANULE);
}

extern crate alloc;
