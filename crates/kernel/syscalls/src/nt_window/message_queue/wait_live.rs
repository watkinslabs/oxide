//! Message/object wait loop; the same queue predicate governs initial and parked admission.
use super::super::*;
use crate::nt_wine_window::queue_raw::wait;

/// The thread's message queue as the wait slot after the objects: ready
/// for work in the named classes that arrived since the thread last looked
/// (any queued work in them for `MWMO_INPUTAVAILABLE`) or an elapsed system
/// timer, expiring at the queue's next timer.
struct QueueSlot { group: Arc<sched::thread_group::ThreadGroup>, tid: u64, wake: u32, mask: u32, next: Option<u64> }

impl sched::nt_object::WaitSlot for QueueSlot {
    fn ready(&mut self, now: u64) -> bool {
        let mut entries = GUI.lock();
        entries.retain(|entry| entry.group.upgrade().is_some());
        let Some(entry) = entries.iter_mut().find(|entry| entry.group.upgrade().is_some_and(|candidate| Arc::ptr_eq(&candidate, &self.group))) else { return false };
        // An elapsed caret blink is pending system-timer work; only future
        // deadlines park (`ipc::win32_window` message_wait_timers).
        entry.windows.lock().expire_timers(now);
        let (timer_pending, park) = entry.windows.lock().message_wait_timers(self.tid, self.mask, now);
        self.next = park;
        super::ready::queue(entry, self.tid, self.wake, self.mask) || timer_pending
    }
    fn deadline(&mut self) -> Option<u64> { self.next }
}

/// Wait until one of the named objects signals (every object and the queue
/// for `MWMO_WAITALL`), the queue holds work in one of the named classes, a
/// user APC arrives (`MWMO_ALERTABLE`) or the timeout expires: one select
/// whose last slot is the queue, parked on the thread's queue list, which
/// the objects and the queue's changes in the named classes wake. A Linux
/// signal restarts the wait with its deadline kept.
/// # C: O(N_objects + N_queued); # Sleeps: yes
pub(crate) fn msg_wait(count: u32, handles: u64, timeout_ms: u32, mask: u32, flags: u32) -> u64 {
    if !wait::count_admitted(count) {
        crate::nt_rtl::set_last_win32_error(wait::ERROR_INVALID_PARAMETER as u64);
        return u64::from(wait::WAIT_FAILED);
    }
    let Some(cur) = sched::live::current().filter(|cur| cur.is_nt_personality()) else { return u64::from(wait::WAIT_FAILED); };
    // Every admitted message wait is a thread waiting for input, which is the
    // state an input-idle wait on this process waits for.
    if wait::latches_input_idle(mask) { drag::mark_idle_for_current(); }
    let Ok(objects) = crate::nt_wait::resolve_wait_objects(handles, count) else {
        crate::nt_rtl::set_last_win32_error(wait::ERROR_INVALID_PARAMETER as u64);
        return u64::from(wait::WAIT_FAILED);
    };
    let tid = cur.tid as u64;
    let (wake, changed) = (wait::wake_mask(flags, mask), mask);
    let Some(wait_list) = super::live::with_entry(|entry, tid| entry.windows.lock().queue_wait(tid, wake, changed)) else { return u64::from(wait::WAIT_FAILED); };
    let deadline = crate::nt_wait::message_deadline(&cur, timeout_ms, wait::deadline_ns(timekeeper::monotonic_ns(), timeout_ms));
    let mut select = sched::nt_object::Select::new(objects, wait::select_op(flags), tid);
    let mut slot = QueueSlot { group: Arc::clone(&cur.thread_group), tid, wake, mask: changed, next: None };
    // SAFETY: msg_wait holds owned wait-list and object references; the
    // queue's changes wake the same thread queue list the objects signal.
    let apc = wait::alertable(flags).then_some(&cur.nt_apc_queue);
    let outcome = unsafe { select.wait_with(&wait_list, deadline.unwrap_or(0), timekeeper::monotonic_ns, apc, &mut slot) };
    if outcome == sched::nt_object::SelectOutcome::UserApc { cur.nt_apc_queue.request_delivery(); }
    match wait::select_result(outcome, count) {
        Some(status) => u64::from(status),
        None => crate::nt_wait::message_interrupted(&cur, timeout_ms, deadline),
    }
}
