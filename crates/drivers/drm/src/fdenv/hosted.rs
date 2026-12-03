use alloc::sync::Arc;
use sync::{Spinlock, TaskList};
use syscall::errno::Errno;
use vfs::FdTable;

static CURRENT: Spinlock<Option<(Arc<FdTable>, usize)>, TaskList> = Spinlock::new(None);

/// Install the table hosted ioctls see as the caller's. # C: O(1)
pub fn set_current_for_tests(fdt: Option<(Arc<FdTable>, usize)>) { *CURRENT.lock() = fdt; }

/// Descriptor table and open-file limit of the hosted caller. # C: O(1)
pub(crate) fn current() -> Result<(Arc<FdTable>, usize), Errno> { CURRENT.lock().clone().ok_or(Errno::Ebadf) }
