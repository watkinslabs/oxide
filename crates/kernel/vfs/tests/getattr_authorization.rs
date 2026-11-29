use core::sync::atomic::{AtomicUsize, Ordering};
use vfs::{default_file_ops, default_inode_ops, mk_mode, Dentry, FileType, InodeBuilder,
          InodeRef, KResult, VfsError, IDENTITY};

static CHECKS: AtomicUsize = AtomicUsize::new(0);

fn deny(_dentry: &Dentry, _inode: &InodeRef) -> KResult<()> {
    CHECKS.fetch_add(1, Ordering::Relaxed);
    Err(VfsError::Eacces)
}

#[test]
fn denied_metadata_does_not_query_version_and_private_inode_skips_hook() {
    let inode = InodeBuilder::new(9, mk_mode(FileType::Regular, 0o644),
        default_inode_ops(), default_file_ops()).version(8).build();
    let dentry = Dentry::new_root(inode.clone());
    vfs::getattr::set_inode_getattr_hook(deny);
    assert!(matches!(vfs::getattr::vfs_getattr_mask(&dentry, &inode, &IDENTITY,
        vfs::getattr::STATX_CHANGE_COOKIE, 0), Err(VfsError::Eacces)));
    assert!(!vfs::inode::inode_maybe_inc_iversion(&inode, false));
    assert_eq!(CHECKS.load(Ordering::Relaxed), 1);
    inode.set_i_flags(vfs::inode::S_PRIVATE);
    assert!(vfs::vfs_getattr(&dentry, &inode, &IDENTITY).is_ok());
    assert_eq!(CHECKS.load(Ordering::Relaxed), 1);
}
