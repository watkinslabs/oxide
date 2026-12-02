//! The one nested retrieval every kernel-side modal loop takes its messages
//! through (scroll-bar tracking, the nonclient right-press wait): sent work is
//! serviced, due timers and caret blinks expire, the next message matching the
//! loop's filter is removed, and an empty queue parks the thread until a
//! matching message, sent work or a quit arrives, as a filtered GetMessage
//! waits. Readiness is the filter's own, never the whole queue's, so messages
//! outside the range left queued do not turn the park into a spin.
use super::super::*;
use ipc::win32_window::{MessageFilter, WinMessage};

/// The next message matching `filter`, a quit included; `None` when the park
/// is interrupted, as a kernel loop may not ignore a pending signal the way
/// the reference's user-mode loop does. # C: O(N_queued * N_windows) per step; # Sleeps: yes
pub(crate) fn next_message(filter: MessageFilter) -> Option<WinMessage> {
    loop {
        while send::pump_current() {}
        let now = timekeeper::monotonic_ns();
        let _ = caret::blink::expire_for_current(now);
        let tid = owner::current_tid()?;
        let found = owner::with_state_mut(|state| {
            state.expire_timers(now);
            state.peek_for_thread(tid, filter, true)
        })?;
        if found.is_some() { return found; }
        crate::nt_gdi::flush_pending_for_current(true);
        if !park(filter) { return None; }
    }
}

/// Park on the process wait list until sent work for this thread or a
/// message matching `filter` is queued, or the next timer or caret deadline
/// passes. False when the park was interrupted. # Sleeps: yes
fn park(filter: MessageFilter) -> bool {
    let Some(cur) = sched::live::current().filter(|cur| cur.is_nt_personality()) else { return false; };
    let group = Arc::clone(&cur.thread_group);
    let tid = cur.tid as u64;
    let Some((wait, deadline)) = super::live::with_entry(|entry, tid| (Arc::clone(&entry.wait), entry.state.next_retrieval_deadline(tid))) else { return false; };
    // SAFETY: park holds owned wait-list and thread-group references, takes
    // the GUI lock only inside the predicate and rechecks filtered readiness
    // after every wake before next_message retrieves.
    let outcome = unsafe { sched::live::wait_event_interruptible_until(&wait, deadline.unwrap_or(0), timekeeper::monotonic_ns, || {
        let mut entries = GUI.lock();
        entries.retain(|entry| entry.group.upgrade().is_some());
        entries.iter().find(|entry| entry.group.upgrade().is_some_and(|candidate| Arc::ptr_eq(&candidate, &group)))
            .is_some_and(|entry| entry.sent.has_for_tid(tid) || entry.state.has_message_since(tid, filter, None))
    }) };
    outcome == sched::task::WaitOutcome::Ready || outcome == sched::task::WaitOutcome::TimedOut
}
