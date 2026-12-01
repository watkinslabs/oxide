use super::*;
use block::{BlockDevice, BlockRequest, MemDisk};
use core::cell::Cell;

fn mount(journal: bool) -> Mount {
    let image: &[u8] = if journal { include_bytes!("../../../tests/mini-j.img") }
        else { include_bytes!("../../../tests/mini.img") };
    let disk = MemDisk::<sync::TaskList>::new(512, image.len() as u64 / 512);
    disk.submit_sync(&mut BlockRequest::new_write(0, image.len() as u32 / 512, image.to_vec())).unwrap();
    Mount::open(disk).unwrap()
}
fn counts(mount: &Mount, depth: usize, active: usize) {
    let state = mount.state.lock();
    assert_eq!(state.handles.get(&ctx_id()).map_or(0, |handle| handle.depth), depth);
    assert_eq!(state.handles.len(), active);
    drop(state);
    assert_eq!(mount.current_handle(), depth != 0);
}
fn change_root(mount: &Mount) -> Result<(), MountError> {
    let (mut bytes, _) = mount.read_inode_bytes(2)?;
    bytes[2..4].copy_from_slice(&313u16.to_le_bytes());
    mount.write_inode_bytes(2, &bytes)
}

#[test]
fn handles_owned_in_both_modes_retain_one_context_through_nested_error() {
    for journal in [false, true] {
        for batch in [false, true] {
            let mount = mount(journal);
            if batch { mount.begin_batch(); }
            mount.run_journaled(crate::JournalCredits::ZERO, |mount| {
                counts(mount, 1, 1);
                let nested: Result<(), _> = mount.run_journaled(crate::JournalCredits::ZERO, |mount| {
                    counts(mount, 2, 1);
                    mount.run_journaled_joined(|mount| { counts(mount, 3, 1); Ok(()) })?;
                    counts(mount, 2, 1);
                    Err(MountError::BlockIo)
                });
                assert_eq!(nested, Err(MountError::BlockIo));
                counts(mount, 1, 1);
                Ok(())
            }).unwrap();
            counts(&mount, 0, 0);
        }
    }
}

#[test]
fn handles_owned_stop_before_publication_even_when_body_returns_error() {
    for journal in [false, true] {
        let mount = mount(journal);
        mount.txn_acquire();
        let published = Cell::new(false);
        let result: Result<(), _> = mount.run_journaled_inner(crate::JournalCredits::new(1, 0), |mount| {
            counts(mount, 1, 1);
            change_root(mount)?;
            Err(MountError::BlockIo)
        }, |mount, staged| {
            counts(mount, 0, 0);
            published.set(true);
            mount.commit_metadata_deferred(staged)
        });
        mount.txn_release();
        assert_eq!(result, Err(MountError::BlockIo));
        assert!(published.get());
        counts(&mount, 0, 0);
        mount.checkpoint_pending().unwrap();
        assert_eq!(mount.read_inode(2).unwrap().uid, 313);
    }
}

#[test]
fn handles_owned_failed_publication_retains_bytes_without_a_phantom_handle() {
    for journal in [false, true] {
        let mount = mount(journal);
        mount.txn_acquire();
        let result = mount.run_journaled_inner(crate::JournalCredits::new(1, 0), change_root, |mount, _| {
            counts(mount, 0, 0);
            Err(MountError::BlockIo)
        });
        mount.txn_release();
        assert_eq!(result, Err(MountError::BlockIo));
        assert!(mount.state.lock().running_buffers.is_some());
        counts(&mount, 0, 0);
        let called = Cell::new(false);
        assert_eq!(mount.run_journaled(crate::JournalCredits::ZERO, |_| { called.set(true); Ok(()) }), Err(MountError::JournalAborted));
        assert!(!called.get());
    }
}

#[test]
fn handles_owned_joined_helpers_cannot_create_an_implicit_outer_operation() {
    for journal in [false, true] {
        for batch in [false, true] {
            let mount = mount(journal);
            if batch { mount.begin_batch(); }
            let called = Cell::new(false);
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                mount.run_journaled_joined(|_| { called.set(true); Ok(()) })
            }));
            assert!(result.is_err());
            assert!(!called.get());
            counts(&mount, 0, 0);
        }
    }
}

#[test]
fn admission_rejects_impossible_grants_before_entering_body() {
    let mount = mount(true);
    let entered = Cell::new(false);
    let result = mount.run_journaled(JournalCredits::new(mount.sb.blocks_count() as usize, 0), |_| {
        entered.set(true);
        Ok(())
    });
    assert_eq!(result, Err(MountError::NoSpace));
    assert!(!entered.get());
    counts(&mount, 0, 0);
}

#[test]
fn admission_debits_distinct_homes_and_refuses_whole_publications() {
    let mount = mount(true);
    let bs = u64::from(mount.sb.block_size);
    let first = 120 * bs;
    let second = first + bs;
    let before = mount.read_meta_byte_range(second, 1).unwrap();
    mount.run_journaled(JournalCredits::new(1, 0), |mount| {
        mount.metadata_write(first, &[1])?;
        mount.metadata_write(first, &[2])?;
        assert_eq!(mount.metadata_modify_ranges(&[(first, 1), (second, 1)], |_, b| {
            b[0] = 3; Ok(())
        }), Err(MountError::NoSpace));
        assert_eq!(mount.read_meta_byte_range(first, 1)?, [2]);
        assert_eq!(mount.read_meta_byte_range(second, 1)?, before);
        assert!(mount.try_extend_journal(JournalCredits::new(1, 0))?);
        mount.metadata_write(second, &[4])
    }).unwrap();
    assert_eq!(mount.read_meta_byte_range(second, 1).unwrap(), [4]);
}

#[test]
fn admission_detached_completion_survives_commit_and_releases_on_drop() {
    let mount = alloc::sync::Arc::new(mount(true));
    mount.begin_batch();
    let one = JournalCredits::new(1, 0);
    let (scope, mut reserved) = mount.begin_journal_reserved(one, one).unwrap();
    assert!(mount.state.lock().handles.reservations() > 0);
    scope.finish(change_root(&mount)).unwrap();
    mount.commit_batch().unwrap();
    counts(&mount, 0, 0);
    let scope = reserved.activate().unwrap();
    assert_eq!(mount.state.lock().handles.reservations(), 0);
    counts(&mount, 1, 1);
    scope.finish(change_root(&mount)).unwrap();
    assert!(matches!(reserved.activate(), Err(MountError::BadBlock)));
    let (prep, canceled) = mount.begin_journal_reserved(JournalCredits::ZERO, one).unwrap();
    drop(canceled);
    prep.finish(Ok(())).unwrap();
    assert_eq!(mount.state.lock().handles.reservations(), 0);
}

#[test]
fn admission_checkpoints_to_fit_a_live_request_and_detached_completion() {
    let mount = alloc::sync::Arc::new(mount(true));
    mount.begin_batch();
    let mut limit = 1;
    while mount.journal_request_pair_fits(JournalCredits::new(limit + 1, 0),
        JournalCredits::new(limit + 1, 0)).unwrap() { limit += 1; }
    let grant = JournalCredits::new(limit, 0);
    mount.run_journaled(JournalCredits::new(1, 0), change_root).unwrap();
    mount.commit_batch_background().unwrap();
    assert!(!mount.state.lock().pending_checkpoints.is_empty());
    let (scope, mut completion) = mount.begin_journal_reserved(grant, grant).unwrap();
    assert!(mount.state.lock().pending_checkpoints.is_empty());
    scope.finish(Ok(())).unwrap();
    let completion = completion.activate().unwrap();
    completion.finish(change_root(&mount)).unwrap();
    mount.commit_batch().unwrap();
    assert_eq!(mount.read_inode(2).unwrap().uid, 313);
}

#[test]
fn freed_running_home_refunds_a_credit_and_keeps_its_revoke() {
    let mount = mount(true);
    let block = mount.alloc_block(0).unwrap();
    mount.begin_batch();
    mount.run_journaled(JournalCredits::new(4, 1), |mount| {
        let bs = u64::from(mount.sb.block_size);
        mount.metadata_write(block * bs, &[27])?;
        mount.free_block(block)?;
        let state = mount.state.lock();
        assert_eq!(state.handles.demand(), JournalCredits::new(1, 0));
        assert_eq!(state.running_forgets.revoke_count(), 1);
        Ok(())
    }).unwrap();
    mount.commit_batch().unwrap();
}
