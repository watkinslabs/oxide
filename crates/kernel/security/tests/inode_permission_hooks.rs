use core::sync::atomic::{AtomicUsize, Ordering};
use security::lsm;
use vfs::{InodeRef, KResult, VfsError};

static CALLS: AtomicUsize = AtomicUsize::new(0);

fn install_next(_: &InodeRef, _: u32) -> KResult<()> {
    CALLS.fetch_add(1, Ordering::Relaxed);
    lsm::register_inode_permission(deny);
    Ok(())
}

fn deny(_: &InodeRef, _: u32) -> KResult<()> {
    CALLS.fetch_add(1, Ordering::Relaxed);
    Err(VfsError::Eacces)
}

#[test]
fn dispatch_finishes_its_snapshot_and_next_lookup_checks_new_provider() {
    // SAFETY: sole initialization in this integration-test process.
    unsafe { security::init().unwrap(); }
    let inode = vfs::InodeBuilder::new(1, 0o40755, vfs::default_inode_ops(),
                                      vfs::default_file_ops()).build();
    lsm::register_inode_permission(install_next);
    assert_eq!(lsm::inode_permission(&inode, vfs::MAY_EXEC), Ok(()));
    assert_eq!(CALLS.load(Ordering::Relaxed), 1);
    for expected in [3, 5] {
        assert_eq!(lsm::inode_permission(&inode, vfs::MAY_EXEC), Err(VfsError::Eacces));
        assert_eq!(CALLS.load(Ordering::Relaxed), expected);
    }

    let cred = vfs::Cred::root();
    vfs::set_inode_mac_hook(lsm::inode_permission);
    assert_eq!(vfs::inode_permission(&inode, vfs::MAY_EXEC, &cred), Err(VfsError::Eacces));
    assert_eq!(CALLS.load(Ordering::Relaxed), 7);
    vfs::set_inode_mac_hook(deny);
    assert_eq!(vfs::inode_permission(&inode, vfs::MAY_EXEC, &cred), Err(VfsError::Eacces));
    assert_eq!(CALLS.load(Ordering::Relaxed), 8);
}
