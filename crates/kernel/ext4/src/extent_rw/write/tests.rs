//! Allocation-context checks for normalized preallocation wiring.
use alloc::{vec, vec::Vec};
use block::{BlockDevice, BlockRequest};

fn mount() -> crate::Mount {
    let image = include_bytes!("../../../tests/mini.img");
    let disk = block::MemDisk::<sync::TaskList>::new(512, image.len() as u64 / 512);
    disk.submit_sync(&mut BlockRequest::new_write(0, image.len() as u32 / 512, image.to_vec())).unwrap();
    crate::Mount::open(disk).unwrap()
}

#[test]
fn normalized_allocation_stops_at_both_inode_pa_neighbors() {
    let m = mount();
    let ino = m.create_file(2, b"pa-neighbors", 0o644, 0, 0).unwrap();
    let left = m.alloc_block(0).unwrap();
    let right = m.alloc_block(0).unwrap();
    m.free_block(left).unwrap();
    m.free_block(right).unwrap();
    m.add_inode_prealloc(ino, 8, vec![left]);
    m.add_inode_prealloc(ino, 40, vec![right]);

    let runs = super::reserve_hole_runs(&m, 20, 36, &[], ino, 37 * 4096, true, None).unwrap();
    assert_eq!(runs[0].logical_start, 20);
    assert_eq!(runs[0].blocks.len(), 17);

    let state = m.state.lock();
    let mut ranges: Vec<_> = state.inode_prealloc[&ino].iter().map(|pa|
        u64::from(pa.logical_start)..u64::from(pa.logical_start) + pa.blocks.len() as u64).collect();
    ranges.sort_unstable_by_key(|range| range.start);
    assert!(ranges.len() > 2, "normalized allocation retained no PA");
    for pair in ranges.windows(2) { assert!(pair[0].end <= pair[1].start, "logical PAs overlap"); }
}
