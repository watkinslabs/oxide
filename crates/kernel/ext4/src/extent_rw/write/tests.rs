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
fn group_prealloc_control_sizes_the_live_locality_tail() {
    let m = mount();
    let ino = m.create_file(2, b"group-prealloc-control", 0o644, 0, 0).unwrap();
    m.set_mb_group_prealloc(2).unwrap();

    let runs = super::reserve_hole_runs(&m, 0, 0, &[], ino, 0, true, None).unwrap();

    assert_eq!(runs[0].blocks.len(), 1);
    let state = m.state.lock();
    let tail: usize = state.group_prealloc.values().flatten()
        .map(|pa| pa.blocks.len()).sum();
    assert_eq!(tail, 2, "the configured cluster target owns the retained locality tail");
}

#[test]
fn zero_group_prealloc_disables_locality_reservations() {
    let m = mount();
    let ino = m.create_file(2, b"group-prealloc-disabled", 0o644, 0, 0).unwrap();
    m.set_mb_group_prealloc(0).unwrap();

    let runs = super::reserve_hole_runs(&m, 0, 0, &[], ino, 0, true, None).unwrap();

    assert_eq!(runs[0].blocks.len(), 1);
    assert!(m.state.lock().group_prealloc.is_empty(),
        "zero must select inode policy instead of retaining a locality tail");
}

#[test]
fn stream_request_control_selects_group_policy() {
    let m = mount();
    let ino = m.create_file(2, b"stream-threshold", 0o644, 0, 0).unwrap();
    m.set_mb_group_prealloc(2).unwrap();
    m.set_mb_stream_req(0);

    let runs = super::reserve_hole_runs(&m, 0, 0, &[], ino, 0, true, None).unwrap();

    assert_eq!(runs[0].blocks.len(), 1);
    assert!(m.state.lock().group_prealloc.is_empty(),
        "a file beyond the live threshold must use inode policy");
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

#[test]
fn dax_extension_allocation_keeps_durable_eof_until_data_completion() {
    let (m, _) = journal_mount();
    let ino = m.create_file(2, b"dax-extension", 0o644, 0, 0).unwrap();
    let bs = u64::from(m.sb.block_size);
    m.orphan_add(ino).unwrap();

    m.prepare_dax_blocks(ino, 0, 2 * bs).unwrap();

    assert_eq!(m.read_inode(ino).unwrap().size, 0,
        "allocation before DAX stores must preserve the recovery EOF");
    assert_eq!(m.read_sb_last_orphan().unwrap(), ino);
}

#[test]
fn dax_extension_finalizer_publishes_only_the_completed_prefix() {
    let (m, _) = journal_mount();
    let ino = m.create_file(2, b"dax-prefix", 0o644, 0, 0).unwrap();
    let bs = u64::from(m.sb.block_size);
    m.orphan_add(ino).unwrap();
    m.prepare_dax_blocks(ino, 0, 3 * bs).unwrap();

    m.finish_dax_extension(ino, 3 * bs, bs).unwrap();

    assert_eq!(m.read_inode(ino).unwrap().size, bs);
    assert_eq!(m.read_sb_last_orphan().unwrap(), 0);
    assert!(m.extent_map(ino).unwrap().iter().all(|&(logical, _, len, _)|
        u64::from(logical) + u64::from(len) <= 1),
        "the failed DAX tail remained mapped after prefix publication");
}

#[test]
fn failed_dax_extension_finalization_stays_recoverable_at_old_eof() {
    let (m, disk) = journal_mount();
    let ino = m.create_file(2, b"dax-recovery", 0o644, 0, 0).unwrap();
    let bs = u64::from(m.sb.block_size);
    m.orphan_add(ino).unwrap();
    m.prepare_dax_blocks(ino, 0, 3 * bs).unwrap();
    m.fail_next_inode_write_for_tests();

    assert_eq!(m.finish_dax_extension(ino, 3 * bs, bs), Err(crate::MountError::BlockIo));
    assert_eq!(m.read_inode(ino).unwrap().size, 0);
    assert_eq!(m.read_sb_last_orphan().unwrap(), ino);
    drop(m);

    let recovered = crate::Mount::open(disk).unwrap();
    assert_eq!(recovered.read_inode(ino).unwrap().size, 0);
    assert_eq!(recovered.read_sb_last_orphan().unwrap(), 0);
    assert!(recovered.extent_map(ino).unwrap().is_empty(),
        "mount recovery did not retire the speculative DAX extension");
}
