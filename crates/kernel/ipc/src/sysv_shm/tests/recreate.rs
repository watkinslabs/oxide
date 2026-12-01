// The image-resize cycle an X client runs: attach, `IPC_RMID` while still
// attached, create a differently-sized replacement. The registry must hand the
// replacement its OWN object and keep the doomed one reachable by id and by
// backing until its last attachment goes.
use super::*;

const IPC_RMID: u64 = 0;

fn create(size: usize, made: &Arc<dyn vmm::FileBacking>) -> i32 {
    let made = made.clone();
    shmget_with_backing_cred(IPC_PRIVATE, size, IPC_CREAT | 0o600, 77, cred(0, 0, &[], true),
        move |_| Ok(made)) as i32
}

fn rmid(id: i32) -> i64 {
    sys_shmctl(&syscall::SyscallArgs { a0: id as u64, a1: IPC_RMID, ..Default::default() })
}

#[test]
fn replacement_after_rmid_while_attached_gets_its_own_object() {
    let _shm = crate::sysv_shm::test_claim::claim_shm();
    let old_obj = backing();
    let new_obj = backing();
    let old = create(3 * 4096, &old_obj);
    assert!(old > 0);
    shm_vma_open(&old_obj); // the reader's attachment
    assert_eq!(rmid(old), 0);
    let new = create(5 * 4096, &new_obj);
    assert!(new > 0 && new != old, "a removed id is never handed out again while it lives");

    let doomed = lookup_by_id(old).expect("attached segment survives RMID");
    assert_ne!(doomed.mode.load(AtomicOrdering::Acquire) & SHM_DEST, 0);
    let fresh = lookup_by_id(new).unwrap();
    assert_eq!(fresh.size, 5 * 4096);
    assert!(Arc::ptr_eq(&fresh.backing, &new_obj), "replacement maps the object built for it");
    assert!(!Arc::ptr_eq(&fresh.backing, &old_obj), "replacement never reuses the doomed object");
    let by_old = lookup_segment_by_backing(&old_obj).expect("detach still resolves the old attachment");
    assert_eq!(by_old.id, old);
    drop((doomed, by_old));

    shm_vma_close(&old_obj); // the reader's shmdt
    assert!(lookup_by_id(old).is_none(), "last detach destroys the doomed segment");
    assert!(lookup_segment_by_backing(&new_obj).is_some_and(|s| s.id == new), "and only it");
    reset();
}
