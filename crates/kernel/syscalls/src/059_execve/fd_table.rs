#![cfg(target_os = "oxide-kernel")]

/// Linux `unshare_files` then close-on-exec. `Enomem` when the private copy
/// cannot be allocated; the caller is past the point of no return.
pub(crate) fn unshare_fd_table_and_close_on_exec(cur: &sched::Task) -> Result<(), i64> {
    // SAFETY: `cur` is the task performing this execve, and execve is the sole
    // fd-table mutator for a task, so every borrow in this fn is single-mutator.
    #[cfg(feature = "debug-fdlife")]
    if let Some(fdt) = unsafe { cur.fd_table_ref() } { crate::fd_life::op(cur, fdt, b"exec-before", -1, -1, 0); }
    // SAFETY: same single-mutator argument — `cur` is mid-execve.
    let shared = unsafe {
        cur.fd_table_ref()
            .map(|fdt| alloc::sync::Arc::strong_count(fdt) > 1)
            .unwrap_or(false)
    };
    if shared {
        // SAFETY: same single-mutator argument — `cur` is mid-execve, so the
        // slot cannot change under the clone.
        let new_fdt = unsafe { cur.fd_table_ref().map(|fdt| fdt.fork_clone()).transpose() }
            .map_err(crate::namei_common::errno_from_vfs)?.map(alloc::sync::Arc::new);
        if let Some(fdt) = new_fdt {
            // SAFETY: execve is the sole fd-table mutator for this task.
            unsafe { cur.replace_fd_table(Some(fdt)); }
        }
    }
    // SAFETY: execve is the sole fd-table mutator for this task.
    if let Some(fdt) = unsafe { cur.fd_table_ref() } { fdt.close_on_exec(); }
    // SAFETY: same single-mutator argument — `cur` is mid-execve.
    #[cfg(feature = "debug-fdlife")]
    if let Some(fdt) = unsafe { cur.fd_table_ref() } { crate::fd_life::op(cur, fdt, b"exec-after", -1, -1, 0); }
    Ok(())
}
