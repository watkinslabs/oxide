//! Message/object wait loop; the same queue predicate governs initial and parked admission.
use super::super::*;
use crate::nt_wine_window::queue_raw::wait;

/// Wait until the queue holds work in one of the named classes, one of the
/// named objects signals, or the timeout expires. The queue occupies the wait
/// slot after the caller's objects and shares their process wait list, so an
/// object another thread signals releases this wait at once.
/// # C: O(N_objects + N_queued); # Sleeps: yes
pub(crate) fn msg_wait(count: u32, handles: u64, timeout_ms: u32, mask: u32) -> u32 {
    if !wait::count_admitted(count) {
        crate::nt_rtl::set_last_win32_error(wait::ERROR_INVALID_PARAMETER as u64);
        return wait::WAIT_FAILED;
    }
    let Some(cur) = sched::live::current().filter(|cur| cur.is_nt_personality()) else { return wait::WAIT_FAILED; };
    // Every admitted message wait is a thread waiting for input, which is the
    // state an input-idle wait on this process waits for.
    if wait::latches_input_idle(mask) { drag::mark_idle_for_current(); }
    let Ok(objects) = crate::nt_wait::resolve_wait_objects(handles, count) else {
        crate::nt_rtl::set_last_win32_error(wait::ERROR_INVALID_PARAMETER as u64);
        return wait::WAIT_FAILED;
    };
    let group = Arc::clone(&cur.thread_group);
    let tid = cur.tid as u64;
    // The objects are tested and the satisfied one consumed by the one
    // select owner, in slot order, before the queue slot after them.
    let mut select = sched::nt_object::Select::new(objects, sched::nt_object::SelectOp::Any, tid);
    let deadline = wait::deadline_ns(timekeeper::monotonic_ns(), timeout_ms);
    loop {
        let now = timekeeper::monotonic_ns();
        // An elapsed caret blink is pending system-timer work; only future
        // deadlines park (`ipc::win32_window` message_wait_timers).
        let Some((ready, queue_deadline, wait_list)) = super::live::with_entry(|entry, tid| {
            entry.state.expire_timers(now);
            let (timer_pending, park) = entry.state.message_wait_timers(tid, mask, now);
            (super::ready::queue(entry,tid,mask) || timer_pending, park, Arc::clone(&entry.wait))
        }) else { return wait::WAIT_FAILED; };
        let expired = deadline.is_some_and(|limit| now >= limit);
        let taken = select.try_satisfy(now).map(|done| done.index as u32);
        let signaled = (0..count).map(|index| taken == Some(index));
        if let Some(status) = wait::step_result(wait::step(signaled, ready, expired), count) { return status; }
        let park = sched::nt_object::earliest_deadline(sched::nt_object::earliest_deadline(deadline.unwrap_or(0), queue_deadline), select.timer_deadline());
        // Each named object holds a wait block for this list, so a signal
        // from any process wakes the park.
        let _watches = select.watch(&wait_list);
        let probe = &select;
        // SAFETY: msg_wait holds owned wait-list and object references and rechecks
        // queue status plus object state after every wake, before answering.
        let outcome = unsafe { sched::live::wait_event_interruptible_until(&wait_list, park, timekeeper::monotonic_ns, || {
            let object_signaled = probe.ready(timekeeper::monotonic_ns());
            let mut entries = GUI.lock();
            entries.retain(|entry| entry.group.upgrade().is_some());
            let queue_ready = entries.iter_mut().find(|entry| entry.group.upgrade().is_some_and(|candidate| Arc::ptr_eq(&candidate, &group)))
                .is_some_and(|entry| super::ready::queue(entry,tid,mask));
            wait::wake_condition(queue_ready, object_signaled)
        }) };
        if outcome == sched::task::WaitOutcome::Ready || outcome == sched::task::WaitOutcome::TimedOut { continue; }
        return wait::WAIT_IO_COMPLETION;
    }
}
