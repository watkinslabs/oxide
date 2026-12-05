//! Ownership of NT byte-range locks (`vfs::WindowsLockContext`): each NT
//! file object is one open whose locks go with its last reference, and each
//! process's locks go when it ends, whichever process still holds the open.

extern crate alloc;
use alloc::{collections::BTreeMap, sync::{Arc, Weak}, vec::Vec};
use core::sync::atomic::{AtomicU64, Ordering};
use sync::{Spinlock, TaskList as TaskListClass};

static NEXT_OPEN: AtomicU64 = AtomicU64::new(1);
/// Inodes each process holds or waits for NT locks on.
static PROCESSES: Spinlock<BTreeMap<u32, Vec<Weak<vfs::Inode>>>, TaskListClass> = Spinlock::new(BTreeMap::new());

/// One NT file object's lock identity on its inode; dropping it removes
/// every lock the open holds.
pub struct NtFileLocks { inode: vfs::InodeRef, open: u64 }

impl NtFileLocks {
    /// A fresh open identity on `inode`. # C: O(1)
    pub fn new(inode: vfs::InodeRef) -> Self { Self { inode, open: NEXT_OPEN.fetch_add(1, Ordering::Relaxed) } }

    /// The open identity locks of this object carry. # C: O(1)
    pub fn open(&self) -> u64 { self.open }

    /// The inode's lock owner. # C: O(1)
    pub fn context(&self) -> &vfs::WindowsLockContext { self.inode.windows_lock_context() }

    /// Record that process `pid` holds or waits for a lock here. # C: O(N_inodes of pid)
    pub fn note_process(&self, pid: u32) {
        let mut processes = PROCESSES.lock();
        let inodes = processes.entry(pid).or_default();
        inodes.retain(|held| held.strong_count() != 0);
        if !inodes.iter().any(|held| core::ptr::eq(held.as_ptr(), Arc::as_ptr(&self.inode))) { inodes.push(Arc::downgrade(&self.inode)); }
    }
}

impl Drop for NtFileLocks {
    fn drop(&mut self) { self.inode.windows_lock_context().remove_fd(self.open); }
}

/// Process `pid` ended: remove every NT lock and queued lock request it
/// has, on every inode. # C: O(N_inodes of pid × N_locks)
pub fn release_process_locks(pid: u32) {
    let Some(inodes) = PROCESSES.lock().remove(&pid) else { return; };
    for inode in inodes.iter().filter_map(Weak::upgrade) { inode.windows_lock_context().remove_process(pid); }
}
