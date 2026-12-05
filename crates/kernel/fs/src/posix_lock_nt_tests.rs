//! `fcntl(F_SETLK)` and NT byte-range locks on one inode refuse each other.

use super::*;
use vfs::{NtLockGrant, NtLockRange, RecordOwner};

fn file() -> vfs::FileRef {
    let inode = vfs::make_static_file_inode(b"shared-lock");
    let dentry = vfs::Dentry::new(Some(vfs::Dentry::new_root(vfs::make_static_file_inode(b"dir"))), alloc::string::String::from("f"), inode.clone());
    vfs::File::new(inode, dentry, vfs::OpenFlags::O_RDWR)
}

fn record(owner: usize, l_type: i16, start: u64, end: u64) -> RecordLock {
    RecordLock { l_type, start, end, owner: RecordOwner::Files(owner), pid: 42 }
}

/// Another owner's `F_SETLK` over an NT-locked range is `EAGAIN`; outside
/// it succeeds.
#[test]
fn setlk_fails_against_an_nt_locked_range() {
    let file = file();
    let ctx = file.inode().file_lock_context();
    assert!(matches!(ctx.nt_lock(NtLockRange { fd: 1, pid: 7, shared: false, start: 100, end: 200 }, None), NtLockGrant::Granted));
    assert_eq!(setlk(&file, &record(0x10, F_WRLCK, 150, 151)), -(Errno::Eagain.as_i32() as i64));
    assert_eq!(setlk(&file, &record(0x10, F_RDLCK, 199, 300)), -(Errno::Eagain.as_i32() as i64), "a read record still meets an exclusive NT lock");
    assert_eq!(setlk(&file, &record(0x10, F_WRLCK, 200, 300)), 0);
    assert_eq!(getlk(&file, &record(0x20, F_WRLCK, 0, 200)).map(|lock| (lock.start, lock.len, lock.pid)), Some((100, 100, 7)), "F_GETLK names the NT lock");
}

/// An NT lock over a range another owner holds by `F_SETLK` is refused,
/// and granted once the record lock is released.
#[test]
fn an_nt_lock_fails_against_an_fcntl_locked_range() {
    let file = file();
    let ctx = file.inode().file_lock_context();
    assert_eq!(setlk(&file, &record(0x10, F_WRLCK, 0, 50)), 0);
    assert!(matches!(ctx.nt_lock(NtLockRange { fd: 1, pid: 7, shared: true, start: 10, end: 20 }, None), NtLockGrant::Conflict));
    assert_eq!(setlk(&file, &record(0x10, F_UNLCK, 0, 50)), 0);
    assert!(matches!(ctx.nt_lock(NtLockRange { fd: 1, pid: 7, shared: true, start: 10, end: 20 }, None), NtLockGrant::Granted));
}
