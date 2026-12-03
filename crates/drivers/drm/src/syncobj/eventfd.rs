//! Eventfd resolution for `SYNCOBJ_EVENTFD`. The eventfd file type belongs
//! to the filesystem layer above this crate; boot installs its resolver.

use sync::{Spinlock, TaskList as HookLock};
use syscall::errno::Errno;
use vfs::{FdTable, File, FileRef};

/// `eventfd_ctx_fdget`: EBADF for a closed descriptor, EINVAL for a file
/// that is not an eventfd.
pub type EventfdFdget = fn(&FdTable, i32) -> Result<FileRef, Errno>;

static FDGET: Spinlock<Option<EventfdFdget>, HookLock> = Spinlock::new(None);

/// Install the eventfd resolver. # C: O(1)
pub fn set_eventfd_fdget(f: EventfdFdget) { *FDGET.lock() = Some(f); }

/// Resolve descriptor `fd` to an eventfd file. # C: O(1)
pub(crate) fn fdget(fdt: &FdTable, fd: i32) -> Result<FileRef, Errno> {
    let f = (*FDGET.lock()).ok_or(Errno::Einval)?;
    f(fdt, fd)
}

/// `eventfd_signal`: add one to the counter. # C: O(1)
pub(crate) fn signal(file: &File) {
    let one = 1u64.to_ne_bytes();
    let _ = file.inode().write(0, &one);
}
