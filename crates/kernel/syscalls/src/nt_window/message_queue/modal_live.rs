//! The one nested retrieval every kernel-side modal loop takes its messages
//! through (scroll-bar tracking, DragDetect, the nonclient right-press wait),
//! shaped as the reference's loops call GetMessage then CallMsgFilter: sent
//! work is serviced, due timers and caret blinks expire, the front hardware
//! message runs the canonical retrieval-time ladder (the capture's client
//! coordinates, WM_SETCURSOR, activation, double clicks), then a posted
//! message matching the loop's filter is taken; a message the message-filter
//! hooks consume is dropped and the next one retrieved. An empty queue parks
//! the thread until a matching message, sent work or a quit arrives, as a
//! filtered GetMessage waits. Readiness is the filter's own, never the whole
//! queue's, so messages outside the range left queued do not turn the park
//! into a spin.
use super::super::*;
use ipc::win32_window::{MessageFilter, WinMessage};
use crate::nt_wine_window::msg_filter;

/// The next message matching `filter`, a quit included, after the
/// message-filter hooks passed it with `code` (`None` offers it to none);
/// `None` when the park is interrupted, as a kernel loop may not ignore a
/// pending signal the way the reference's user-mode loop does.
/// # C: O(N_queued * N_windows) per step plus the ladder and hooks; # Sleeps: yes
pub(crate) fn next_message(filter: MessageFilter, code: Option<i32>) -> Option<WinMessage> {
    loop {
        let message = retrieve(filter)?;
        if let Some(message) = message {
            // A quit ends the loop before any filter sees it, as GetMessage
            // returning false does.
            if message.message != ipc::win32_window::WM_QUIT && code.is_some_and(|code| consumed(message, code)) { continue; }
            return Some(message);
        }
    }
}

/// TranslateMessage then DispatchMessage of a message the loop does not act
/// on itself. # C: as the procedure; # Sleeps: yes
pub(crate) fn dispatch(message: WinMessage) {
    let hwnd = message.hwnd.map_or(0, |hwnd| hwnd.raw() as u64);
    let _ = crate::nt_wine_window::translate_message(hwnd, message.message, message.wparam, message.lparam);
    let _ = crate::nt_wine_window::raw_callback::dispatch_retrieved(hwnd, message.message, message.wparam, message.lparam as u64);
}

/// One retrieval: `Some(None)` when a filtered message was consumed by the
/// ladder or the hooks and the loop retrieves again. # Sleeps: yes
fn retrieve(filter: MessageFilter) -> Option<Option<WinMessage>> {
    let mut scanned = None;
    loop {
        while send::pump_current() {}
        let now = timekeeper::monotonic_ns();
        let _ = caret::blink::expire_for_current(now);
        let tid = owner::current_tid()?;
        owner::with_state_mut(|state| state.expire_timers(now))?;
        let scope = hardware::Scope { hwnd: filter.hwnd.map_or(0, |hwnd| hwnd.raw() as u64), first: filter.first, last: filter.last,
            flags: ipc::win32_window::queue_status::PM_REMOVE };
        let found = match hardware::process_scope_for_current(scope) {
            hardware::Stage::Again | hardware::Stage::Next(_) => return Some(None),
            // The translated view is what the loop sees; the raw event leaves the queue.
            hardware::Stage::Prepared(selected) => owner::with_state_mut(|state| state.read_selected_for_thread(tid, selected.id, true)
                .map(|_| selected.message))?,
            hardware::Stage::Drained(mark) => { scanned = Some(mark); owner::with_state_mut(|state| state.peek_posted_for_thread(tid, filter, true))? }
            hardware::Stage::Ready => owner::with_state_mut(|state| state.peek_posted_for_thread(tid, filter, true))?,
        };
        if found.is_some() { return Some(found); }
        crate::nt_gdi::flush_pending_for_current(true);
        if !park(filter, scanned) { return None; }
    }
}

/// `NtUserCallMsgFilter` on one retrieved message, offered with the time and
/// point its queue entry carried. # Sleeps: yes
fn consumed(message: WinMessage, code: i32) -> bool {
    let stamp = user_input::message_stamp_for_current();
    let mut record = msg_filter::encode(message, stamp.time, stamp.pt);
    winproc::call_msg_filter(code, &mut record)
}

/// Park on the process wait list until sent work for this thread or a
/// message matching `filter` is queued past the raw input already examined,
/// or the next timer or caret deadline passes. False when the park was
/// interrupted. # Sleeps: yes
fn park(filter: MessageFilter, scanned: Option<u64>) -> bool {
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
            .is_some_and(|entry| entry.sent.has_for_tid(tid) || entry.state.has_message_since(tid, filter, scanned))
    }) };
    outcome == sched::task::WaitOutcome::Ready || outcome == sched::task::WaitOutcome::TimedOut
}
