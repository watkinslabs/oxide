//! `install_open_at` owns the single Linux `do_dentry_open` / `vfs_open`
//! `f_op->open` call. Syscall layers must not pre-call `inode->i_fop->open`.

use std::sync::{Arc, Mutex};
use std::sync::atomic::{AtomicUsize, Ordering};

use vfs::{Dentry, FdTable, File, FileOps, FileType, InodeBuilder, KResult, OpenFlags, VfsError, default_inode_ops, mk_mode};

static OPEN_CALLS: AtomicUsize = AtomicUsize::new(0);
static RELEASE_CALLS: AtomicUsize = AtomicUsize::new(0);
static TEST_LOCK: Mutex<()> = Mutex::new(());

fn reset_counts() {
    vfs::file::drain_delayed_files();
    OPEN_CALLS.store(0, Ordering::SeqCst);
    RELEASE_CALLS.store(0, Ordering::SeqCst);
}

struct CountOpenOps;

impl FileOps for CountOpenOps {
    fn on_open_file(&self, file: &File) -> KResult<()> {
        assert!(!file.f_mode().contains(vfs::Fmode::PATH));
        OPEN_CALLS.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    fn on_release_file(&self, _file: &File) {
        RELEASE_CALLS.fetch_add(1, Ordering::SeqCst);
    }
}

struct RejectOpenOps;

impl FileOps for RejectOpenOps {
    fn on_open_file(&self, _file: &File) -> KResult<()> {
        OPEN_CALLS.fetch_add(1, Ordering::SeqCst);
        Err(VfsError::Ebusy)
    }

    fn on_release_file(&self, _file: &File) {
        RELEASE_CALLS.fetch_add(1, Ordering::SeqCst);
    }
}

#[test]
fn install_open_at_runs_file_open_hook_once() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    reset_counts();
    let fdt = FdTable::new();
    let inode = InodeBuilder::new(0x7210, mk_mode(FileType::Regular, 0o644),
        default_inode_ops(), Arc::new(CountOpenOps)).build();
    let dentry = Dentry::new_root(Arc::clone(&inode));

    let fd = vfs::file::install_open_at(&fdt, inode, dentry, OpenFlags::O_RDONLY,
        0, vfs::FileCred::root(), usize::MAX, None).unwrap();

    assert_eq!(fd, 0);
    assert_eq!(OPEN_CALLS.load(Ordering::SeqCst), 1);
    assert!(fdt.get(fd).unwrap().f_mode().contains(vfs::Fmode::OPENED));
    drop(fdt);
    vfs::file::drain_delayed_files();
    assert_eq!(RELEASE_CALLS.load(Ordering::SeqCst), 1);
}

#[test]
fn install_open_at_skips_open_hook_for_opath() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    reset_counts();
    let fdt = FdTable::new();
    let inode = InodeBuilder::new(0x7211, mk_mode(FileType::Regular, 0o644),
        default_inode_ops(), Arc::new(CountOpenOps)).build();
    let dentry = Dentry::new_root(Arc::clone(&inode));

    let fd = vfs::file::install_open_at(&fdt, inode, dentry, OpenFlags::O_PATH,
        0, vfs::FileCred::root(), usize::MAX, None).unwrap();

    assert_eq!(fd, 0);
    assert_eq!(OPEN_CALLS.load(Ordering::SeqCst), 0);
    let mode = fdt.get(fd).unwrap().f_mode();
    assert!(mode.contains(vfs::Fmode::PATH));
    assert!(mode.contains(vfs::Fmode::OPENED));
    drop(fdt);
    vfs::file::drain_delayed_files();
    assert_eq!(RELEASE_CALLS.load(Ordering::SeqCst), 0,
        "O_PATH uses empty fops and never releases an unopened backend");
}

#[test]
fn failed_backend_open_does_not_run_release() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    reset_counts();
    let inode = InodeBuilder::new(0x7215, mk_mode(FileType::Regular, 0o644),
        default_inode_ops(), Arc::new(RejectOpenOps)).build();
    let dentry = Dentry::new_root(Arc::clone(&inode));

    let result = vfs::file::open_file_at(inode, dentry, OpenFlags::O_RDONLY,
        0, vfs::FileCred::root(), None);
    vfs::file::drain_delayed_files();

    assert!(matches!(result, Err(VfsError::Ebusy)));
    assert_eq!(OPEN_CALLS.load(Ordering::SeqCst), 1);
    assert_eq!(RELEASE_CALLS.load(Ordering::SeqCst), 0);
}

#[test]
fn post_open_odirect_rejection_runs_release_once() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    reset_counts();
    let inode = InodeBuilder::new(0x7216, mk_mode(FileType::Regular, 0o644),
        default_inode_ops(), Arc::new(CountOpenOps)).build();
    let dentry = Dentry::new_root(Arc::clone(&inode));

    let result = vfs::file::open_file_at(inode, dentry,
        OpenFlags::O_RDONLY | OpenFlags::O_DIRECT, 0, vfs::FileCred::root(), None);
    vfs::file::drain_delayed_files();

    assert!(matches!(result, Err(VfsError::Einval)));
    assert_eq!(OPEN_CALLS.load(Ordering::SeqCst), 1);
    assert_eq!(RELEASE_CALLS.load(Ordering::SeqCst), 1,
        "failure after successful backend open must run final release");
}

#[test]
fn install_open_at_returns_truncate_error_before_fd_install() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    reset_counts();
    let fdt = FdTable::new();
    let inode = InodeBuilder::new(0x7212, mk_mode(FileType::Regular, 0o644),
        default_inode_ops(), Arc::new(CountOpenOps)).build();
    let dentry = Dentry::new_root(Arc::clone(&inode));

    let err = vfs::file::install_open_at(&fdt, inode, dentry,
        OpenFlags::O_WRONLY | OpenFlags::O_TRUNC, 0, vfs::FileCred::root(), usize::MAX, None);
    vfs::file::drain_delayed_files();

    assert_eq!(err, Err(VfsError::Erofs));
    assert_eq!(OPEN_CALLS.load(Ordering::SeqCst), 1);
    assert_eq!(fdt.count(), 0);
    assert_eq!(RELEASE_CALLS.load(Ordering::SeqCst), 1,
        "truncate failure happens after the opened transition");
}

#[test]
fn install_open_at_ignores_truncate_for_char_device() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    reset_counts();
    let fdt = FdTable::new();
    let inode = InodeBuilder::new(0x7214, mk_mode(FileType::CharDev, 0o666),
        default_inode_ops(), Arc::new(CountOpenOps)).build();
    let dentry = Dentry::new_root(Arc::clone(&inode));

    let fd = vfs::file::install_open_at(&fdt, inode, dentry,
        OpenFlags::O_WRONLY | OpenFlags::O_TRUNC, 0, vfs::FileCred::root(), usize::MAX, None)
        .expect("O_TRUNC must not truncate a character device");

    assert_eq!(fd, 0);
    assert_eq!(OPEN_CALLS.load(Ordering::SeqCst), 1);
    assert!(fdt.get(fd).is_ok());
}

#[test]
fn install_open_at_emfile_precedes_open_and_truncate_side_effects() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    reset_counts();
    let fdt = FdTable::new();
    let inode = InodeBuilder::new(0x7213, mk_mode(FileType::Regular, 0o644),
        default_inode_ops(), Arc::new(CountOpenOps)).build();
    let dentry = Dentry::new_root(Arc::clone(&inode));

    let err = vfs::file::install_open_at(&fdt, inode, dentry,
        OpenFlags::O_WRONLY | OpenFlags::O_TRUNC, 0, vfs::FileCred::root(), 0, None);

    assert_eq!(err, Err(VfsError::Emfile));
    assert_eq!(OPEN_CALLS.load(Ordering::SeqCst), 0);
    assert_eq!(fdt.count(), 0);
}
