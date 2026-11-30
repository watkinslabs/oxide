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
    assert_eq!(state.active_handles, active);
    assert_eq!(state.active_handles, state.handles.len());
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
            mount.run_journaled(|mount| {
                counts(mount, 1, 1);
                let nested: Result<(), _> = mount.run_journaled(|mount| {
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
        let result: Result<(), _> = mount.run_journaled_inner(|mount| {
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
        let result = mount.run_journaled_inner(change_root, |mount, _| {
            counts(mount, 0, 0);
            Err(MountError::BlockIo)
        });
        mount.txn_release();
        assert_eq!(result, Err(MountError::BlockIo));
        assert!(mount.state.lock().running_buffers.is_some());
        counts(&mount, 0, 0);
        let called = Cell::new(false);
        assert_eq!(mount.run_journaled(|_| { called.set(true); Ok(()) }), Err(MountError::JournalAborted));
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
