use alloc::sync::Arc;
use syscall::errno::Errno;
use vfs::FdTable;

/// Descriptor table and open-file limit of the calling task. # C: O(1)
pub(crate) fn current() -> Result<(Arc<FdTable>, usize), Errno> {
    let task = sched::current().ok_or(Errno::Ebadf)?;
    Ok((task.clone_fd_table().ok_or(Errno::Ebadf)?, task.nofile_soft()))
}
