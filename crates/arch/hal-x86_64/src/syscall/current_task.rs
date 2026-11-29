/// Native module ABI slot for the running task pointer.
pub const LINUX_CURRENT_TASK_OFFSET: usize = 32;

/// Local task selected by the scheduler. Boot installs a zeroed CPU page.
/// # C: O(1)
#[cfg(all(target_os = "oxide-kernel", target_arch = "x86_64"))]
#[inline]
pub fn linux_current_task() -> *const () {
    let task: *const ();
    // SAFETY: kernel GS addresses the calling CPU's page throughout this load.
    unsafe { core::arch::asm!("mov {task}, gs:[{off}]", off = const LINUX_CURRENT_TASK_OFFSET,
        task = out(reg) task, options(readonly, nostack, preserves_flags)); }
    task
}

/// Publish the running task in this CPU's native module ABI slot.
/// # SAFETY: caller owns this CPU's scheduler switch with preemption disabled.
/// # C: O(1)
pub unsafe fn set_linux_current_task(task: *const ()) {
    #[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
    // SAFETY: kernel GS addresses this CPU's page; the switch owns its current-task publication.
    unsafe { core::arch::asm!("mov gs:[{off}], {task}", off = const LINUX_CURRENT_TASK_OFFSET,
        task = in(reg) task, options(nostack, preserves_flags)); }
    #[cfg(not(all(target_arch = "x86_64", target_os = "oxide-kernel")))]
    { let _ = task; }
}
