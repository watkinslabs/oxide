//! Allocation-context checks for normalized preallocation wiring.
use alloc::{vec, vec::Vec};
use alloc::sync::Arc;
use block::{BlockDevice, BlockRequest};

fn mount() -> crate::Mount {
    let image = include_bytes!("../../../tests/mini.img");
    let disk = block::MemDisk::<sync::TaskList>::new(512, image.len() as u64 / 512);
    disk.submit_sync(&mut BlockRequest::new_write(0, image.len() as u32 / 512, image.to_vec())).unwrap();
    crate::Mount::open(disk).unwrap()
}

fn journal_mount() -> (crate::Mount, Arc<dyn BlockDevice>) {
    let image = include_bytes!("../../../tests/mini-j.img");
    let disk: Arc<dyn BlockDevice> = block::MemDisk::<sync::TaskList>::new(
        512, image.len() as u64 / 512);
    disk.submit_sync(&mut BlockRequest::new_write(
        0, image.len() as u32 / 512, image.to_vec())).unwrap();
    (crate::Mount::open(disk.clone()).unwrap(), disk)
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

#[test]
fn failed_second_hole_and_failed_cleanup_abort_the_shared_transaction() {
    let (m, disk) = journal_mount();
    let free = m.state_free_blocks();
    let mapped = super::super::collect::PhysRun {
        logical: 1, phys: 100, len: 1, unwritten: false,
    };
    m.fail_alloc_block_after_for_tests(1);
    m.fail_next_free_block_for_tests();
    let result = m.run_journaled(crate::JournalCredits::new(8, 2), |m| {
        super::reserve_hole_runs(m, 0, 2, &[mapped], 12, 0, false, None).map(|_| ())
    });
    assert_eq!(result, Err(crate::MountError::BlockIo));
    assert_eq!(m.free_block_failure_count_for_tests(), 1);
    assert_eq!(m.check_journal_writable(), Err(crate::MountError::JournalAborted));
    drop(m);

    let reopened = crate::Mount::open(disk).expect("aborted allocation transaction was not durable");
    assert_eq!(reopened.state_free_blocks(), free);
}

#[test]
fn failed_write_does_not_free_unused_blocks_from_an_implied_cluster() {
    let m = mount();
    let ino = m.create_file(2, b"implied-rollback", 0o644, 0, 0).unwrap();
    m.fail_next_free_block_for_tests();
    let cause = crate::MountError::BlockIo;
    let error = super::mapped::WriteError::Undo {
        cause,
        old_size: 0,
        allocated: Vec::new(),
        reserved: vec![super::ReservedRun {
            logical_start: 1,
            blocks: vec![100, 101],
            charge_blocks: vec![0, 0],
            from_inode_pa: false,
            from_group_pa: false,
            implied_cluster: true,
            group_cpu: None,
            group_reservation: Vec::new(),
            inode_lease: None,
        }],
        unused_from: vec![0],
    };
    let result: Result<(), _> = m.run_journaled(crate::JournalCredits::new(4, 1), |m| {
        Err(error.finish(m, ino))
    });
    assert_eq!(result, Err(cause));
    assert_eq!(m.free_block_failure_count_for_tests(), 0,
        "an implied cluster is owned by its existing mapping, not rollback");
    assert_eq!(m.check_journal_writable(), Ok(()));
}
