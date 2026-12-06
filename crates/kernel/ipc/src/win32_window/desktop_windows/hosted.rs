//! Hosted builds have no calling task: requests run as no thread, and tests
//! name the thread input directly (`WindowManager::enter_thread`).
use alloc::sync::Weak;
use sched::thread_group::ThreadGroup;

/// # C: O(1)
pub(super) fn member_tid(_group: &Weak<ThreadGroup>) -> Option<u64> { None }
