use alloc::vec;
use super::*;
use crate::extent_rw::PhysRun;

fn run(logical: u32, phys: u64, len: u32, unwritten: bool) -> PhysRun {
    PhysRun { logical, phys, len, unwritten }
}

#[test]
fn in_place_plan_covers_adjacent_initialized_runs() {
    let extents = [run(0, 100, 2, false), run(2, 900, 2, false)];
    let plan = dio_write_plan(&extents, 0, 4 * 4096, 4096).unwrap();
    assert_eq!(plan.requests,
        vec![(0, 100, 2 * 4096), (2 * 4096, 900, 2 * 4096)]);
    assert!(plan.unwritten.is_empty());
}

#[test]
fn in_place_plan_refuses_a_logical_hole() {
    let extents = [run(0, 100, 1, false), run(2, 102, 1, false)];
    assert!(dio_write_plan(&extents, 0, 3 * 4096, 4096).is_none());
}

#[test]
fn in_place_plan_refuses_unwritten_storage() {
    let extents = [run(0, 100, 2, true)];
    let plan = dio_write_plan(&extents, 0, 4096, 4096).unwrap();
    assert_eq!(plan.unwritten, vec![(0, 1)]);
}

#[test]
fn in_place_plan_accepts_an_empty_range_without_extents() {
    let plan = dio_write_plan(&[], 4096, 4096, 4096).unwrap();
    assert!(plan.requests.is_empty());
    assert!(plan.unwritten.is_empty());
}

#[test]
fn device_range_preserves_sub_filesystem_block_offset() {
    assert_eq!(dio_device_range(100, 512, 512, 4096, 512), Some((801, 1)));
    assert_eq!(dio_device_range(100, 0, 4096, 4096, 512), Some((800, 8)));
    assert_eq!(dio_device_range(100, 256, 512, 4096, 512), None);
}
