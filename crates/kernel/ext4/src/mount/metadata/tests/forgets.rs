use super::*;
use crate::Mount;
use alloc::{vec, vec::Vec};
use block::{BlockDevice, BlockRequest, MemDisk};

#[test]
fn running_forgets_count_tracks_disjoint_transitions_and_cancellation() {
    let mut records = RunningForgets::new();
    records.insert(7, JournalForget::Revoke);
    records.insert(7, JournalForget::Revoke);
    records.insert(3, JournalForget::Forget);
    assert_eq!(records.revoke_count(), 1);
    assert_eq!(records.blocks().copied().collect::<Vec<_>>(), vec![3, 7]);
    records.insert(7, JournalForget::Forget);
    assert_eq!(records.revoke_count(), 0);
    records.insert(3, JournalForget::Revoke);
    assert_eq!(records.revokes().copied().collect::<Vec<_>>(), vec![3]);
    assert!(records.cancel(3));
    assert!(!records.cancel(3));
    assert_eq!(records.revoke_count(), 0);
    assert!(!records.is_empty());
    records.clear();
    assert!(records.is_empty());
    assert_eq!(records.blocks().count(), 0);
}

fn mount() -> Mount {
    let image = include_bytes!("../../../../tests/mini-j.img");
    let disk = MemDisk::<sync::TaskList>::new(512, image.len() as u64 / 512);
    disk.submit_sync(&mut BlockRequest::new_write(0, (image.len() / 512) as u32, image.to_vec())).unwrap();
    let mount = Mount::open(disk).unwrap();
    mount.mark_state_dirty().unwrap();
    mount.begin_batch();
    mount
}

#[test]
fn canonical_metadata_rewrite_cancels_either_retirement_kind() {
    let mount = mount();
    for kind in [JournalForget::Forget, JournalForget::Revoke] {
        let bytes = mount.read_metadata_block(2).unwrap();
        mount.state.lock().running_forgets.insert(2, kind);
        mount.run_journaled(crate::JournalCredits::new(1, 0), |m| m.publish_prepared_metadata(vec![crate::jbd2::StagedBlock {
            target_lba: 2, data: bytes,
        }])).unwrap();
        let state = mount.state.lock();
        assert!(state.running_forgets.is_empty());
        assert_eq!(state.running_forgets.revoke_count(), 0);
        assert!(state.running_buffers.as_ref().unwrap().contains(&2));
    }
}

#[test]
fn checkpoint_retirement_visits_the_union_of_forget_and_revoke() {
    let mount = mount();
    let first = mount.read_metadata_block(2).unwrap();
    let second = mount.read_metadata_block(3).unwrap();
    mount.run_journaled(crate::JournalCredits::new(2, 0), |m| m.publish_prepared_metadata(vec![
        crate::jbd2::StagedBlock { target_lba: 2, data: first },
        crate::jbd2::StagedBlock { target_lba: 3, data: second },
    ])).unwrap();
    mount.commit_batch_inner().unwrap();
    let mut state = mount.state.lock();
    assert!(state.pending_checkpoints.iter().any(|tx| tx.staged.contains_key(&2)));
    assert!(state.pending_checkpoints.iter().any(|tx| tx.staged.contains_key(&3)));
    state.running_forgets.insert(2, JournalForget::Forget);
    state.running_forgets.insert(3, JournalForget::Revoke);
    state.commit_metadata_forgets();
    assert!(state.pending_checkpoints.iter().all(|tx| !tx.staged.contains_key(&2) && !tx.staged.contains_key(&3)));
    assert_eq!(state.metadata_buffers.get(&2).unwrap().checkpoint_refs, 0);
    assert_eq!(state.metadata_buffers.get(&3).unwrap().checkpoint_refs, 0);
    assert_eq!(state.running_forgets.revoke_count(), 1, "retirement does not independently clear transaction membership");
    state.finish_running_metadata(true);
    assert!(state.running_forgets.is_empty());
}
