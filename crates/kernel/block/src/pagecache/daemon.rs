//! The background flusher, selected per target.
//!
//! `kernel.rs` — the `kflushd` thread, its wait list and the clock.
//! `hosted.rs` — the same surface with no thread behind it.

use core::sync::atomic::{AtomicU32, Ordering};

static TASK_ID: AtomicU32 = AtomicU32::new(0);

#[cfg(any(target_os = "oxide-kernel", test))]
pub(super) fn record_task_id(tid: u32) {
    TASK_ID.store(tid, Ordering::Release);
}

/// Stable task id of the persistent background flusher. # C: O(1)
pub fn flusher_task_id() -> Option<u32> {
    match TASK_ID.load(Ordering::Acquire) {
        0 => None,
        tid => Some(tid),
    }
}

#[cfg(target_os = "oxide-kernel")]
#[path = "daemon/kernel.rs"]
mod imp;
#[cfg(not(target_os = "oxide-kernel"))]
#[path = "daemon/hosted.rs"]
mod imp;

pub use imp::{spawn_daemons, wake_flusher};

#[cfg(test)]
mod tests {
    #[test]
    fn zero_is_absent_and_a_started_task_is_reported() {
        assert_eq!(super::flusher_task_id(), None);
        super::record_task_id(47);
        assert_eq!(super::flusher_task_id(), Some(47));
    }
}
