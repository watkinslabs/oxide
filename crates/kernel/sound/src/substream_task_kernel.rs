//! Opener identity from the live scheduler.

/// Thread-group id of the task opening a substream. # C: O(1)
pub(crate) fn current_tgid() -> u32 {
    sched::live::current().map_or(0, |t| t.tgid.load(core::sync::atomic::Ordering::Acquire))
}

/// `tgid` as the reading task's pid namespace numbers it. # C: O(log tasks)
pub(crate) fn pid_vnr(tgid: u32) -> i64 { sched::live::registry::display_vpid(tgid) as i64 }
