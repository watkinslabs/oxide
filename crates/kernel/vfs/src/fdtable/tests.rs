use alloc::sync::Arc;
use core::time::Duration;

use crate::{Dentry, FdTable, File, FileType, InodeBuilder, InodeRef, OpenFlags, VfsError};
use crate::{default_file_ops, default_inode_ops, mk_mode};

fn file(ino: u64) -> crate::FileRef {
    let inode: InodeRef = InodeBuilder::new(
        ino, mk_mode(FileType::Regular, 0o600), default_inode_ops(), default_file_ops(),
    ).build();
    let dentry = Dentry::new_root(Arc::clone(&inode));
    File::new(inode, dentry, OpenFlags::O_RDWR)
}

#[test]
fn negative_get_rejects_without_fdtable_lock() {
    let table = Arc::new(FdTable::new());
    let held = table.inner.lock();
    let worker_table = Arc::clone(&table);
    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    let (tx, rx) = std::sync::mpsc::channel();
    let worker = std::thread::spawn(move || {
        ready_tx.send(()).unwrap();
        tx.send(worker_table.get(-1)).unwrap();
    });

    ready_rx.recv().unwrap();
    assert!(matches!(rx.recv_timeout(Duration::from_secs(1)).unwrap(), Err(VfsError::Ebadf)));
    drop(held);
    worker.join().unwrap();
}

#[test]
fn dup_file_min_limit_keeps_pinned_file_after_source_reuse() {
    let table = FdTable::new();
    let source = table.alloc(file(1)).unwrap();
    let pinned = table.get(source).unwrap();

    table.close(source).unwrap();
    let replacement = file(2);
    assert_eq!(table.alloc(replacement.clone()).unwrap(), source);

    let duplicated = table.dup_file_min_limit(&pinned, 0, false, 8).unwrap();
    assert_eq!(duplicated, 1);
    assert!(crate::FileRef::ptr_eq(&table.get(duplicated).unwrap(), &pinned));
    assert!(!crate::FileRef::ptr_eq(&table.get(duplicated).unwrap(), &replacement));
}

#[test]
fn dup_file_min_limit_publishes_lowest_fd_and_cloexec_together() {
    let table = FdTable::new();
    let pinned = file(3);
    let fd0 = table.alloc(file(4)).unwrap();
    let reserved = table.get_unused_fd_flags(OpenFlags::empty(), 8).unwrap();
    let fd2 = table.alloc(file(5)).unwrap();
    table.close(fd2).unwrap();
    let refs = crate::FileRef::strong_count(&pinned);

    let duplicated = table.dup_file_min_limit(&pinned, fd0, true, fd2 as usize + 1).unwrap();
    let installed = table.get(duplicated).unwrap();
    assert_eq!(reserved, 1);
    assert_eq!(duplicated, fd2, "live reservation is not available for duplication");
    assert!(table.cloexec(duplicated).unwrap());
    assert!(crate::FileRef::ptr_eq(&installed, &pinned));
    assert_eq!(crate::FileRef::strong_count(&pinned), refs + 2, "fd plus temporary get reference");
    let refs_after_install = crate::FileRef::strong_count(&pinned);
    assert_eq!(table.dup_file_min_limit(&pinned, -1, false, 8), Err(VfsError::Einval));
    assert_eq!(table.dup_file_min_limit(&pinned, 8, false, 8), Err(VfsError::Einval));
    assert_eq!(crate::FileRef::strong_count(&pinned), refs_after_install, "failed duplication adds no reference");
    table.put_unused_fd(reserved);
}

#[test]
fn close_range_cannot_cancel_inflight_reservation() {
    let table = FdTable::new();
    let reserved = table.get_unused_fd_flags(OpenFlags::O_CLOEXEC, 8).unwrap();
    table.close_range(reserved as u32, reserved as u32, false);

    assert!(table.try_fd_install(reserved, file(6)).is_ok());
    assert!(table.get(reserved).is_ok());
}

#[test]
fn close_on_exec_cannot_cancel_inflight_reservation() {
    let table = FdTable::new();
    let reserved = table.get_unused_fd_flags(OpenFlags::O_CLOEXEC, 8).unwrap();
    table.close_on_exec();

    assert!(table.try_fd_install(reserved, file(7)).is_ok());
    assert!(table.cloexec(reserved).unwrap());
}

#[test]
fn fork_clone_does_not_inherit_parent_reservations() {
    let table = FdTable::new();
    let reserved = table.get_unused_fd_flags(OpenFlags::O_CLOEXEC, 8).unwrap();
    let child = table.fork_clone().unwrap();

    assert_eq!(child.count(), 0);
    assert!(matches!(child.get(reserved), Err(VfsError::Ebadf)));
    assert!(table.try_fd_install(reserved, file(8)).is_ok());
}
