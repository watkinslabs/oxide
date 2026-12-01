use core::sync::atomic::Ordering;

/// Kernel-thread identity in the exported task flag word.
const PF_KTHREAD: u64 = 0x0020_0000;

/// Project task identity without inferring it from a transient mm slot. # C: O(1)
pub(crate) fn flags(task: &sched::Task) -> u64 {
    if task.kernel_thread.load(Ordering::Acquire) { PF_KTHREAD } else { 0 }
}
