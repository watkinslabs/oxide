//! The one nested retrieval every kernel-side modal loop takes its messages
//! through (scroll-bar tracking, DragDetect, the nonclient right-press wait,
//! menu tracking). `next_message` is shaped as the reference's loops call
//! GetMessage then CallMsgFilter: sent work is serviced, due timers and caret
//! blinks expire, the front hardware message runs the canonical
//! retrieval-time ladder (the capture's client coordinates, WM_SETCURSOR,
//! activation, double clicks), then a posted message matching the loop's
//! filter is taken; a message the message-filter hooks consume is dropped and
//! the next one retrieved. An empty queue parks the thread until a matching
//! message, sent work or a quit arrives, as a filtered GetMessage waits.
//! Readiness is the filter's own, never the whole queue's, so messages outside
//! the range left queued do not turn the park into a spin. `peek_message`,
//! `remove_message` and `Empty::wait` are the same retrieval for a loop that
//! peeks without removing and decides afterwards whether the message is its
//! own (PeekMessage PM_NOREMOVE, CallMsgFilter, PeekMessage PM_REMOVE,
//! MsgWaitForMultipleObjectsEx), as the menu loop does.
use super::super::*;
use ipc::win32_window::{MessageFilter, WinMessage};
use ipc::win32_window::queue_status::{PM_NOREMOVE, PM_REMOVE};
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
    translate(message);
    dispatch_message(message);
}

/// TranslateMessage of one retrieved message: a key the loop leaves to the
/// application posts its character. # C: O(1) plus the post
pub(crate) fn translate(message: WinMessage) {
    let hwnd = message.hwnd.map_or(0, |hwnd| hwnd.raw() as u64);
    let _ = crate::nt_wine_window::translate_message(hwnd, message.message, message.wparam, message.lparam);
}

/// DispatchMessage of one retrieved message. # C: as the procedure; # Sleeps: yes
pub(crate) fn dispatch_message(message: WinMessage) {
    let hwnd = message.hwnd.map_or(0, |hwnd| hwnd.raw() as u64);
    let _ = crate::nt_wine_window::raw_callback::dispatch_retrieved(hwnd, message.message, message.wparam, message.lparam as u64);
}

/// A peek that found nothing, carrying how far raw input was examined so the
/// wait that follows is not woken by input the peek already passed over.
pub(crate) struct Empty { scanned: Option<u64> }

impl Empty {
    /// MsgWaitForMultipleObjectsEx on the loop's filter: park until a message
    /// it admits, sent work, or a timer or caret deadline. False when the
    /// park was interrupted. # Sleeps: yes
    pub(crate) fn wait(self, filter: MessageFilter) -> bool {
        crate::nt_gdi::flush_pending_for_current(true);
        park(filter, self.scanned)
    }
}

/// PeekMessage(PM_NOREMOVE) then CallMsgFilter with `code`: the front message
/// matching `filter`, left queued; a message the hooks consume is removed and
/// the next one peeked. Never waits. # C: as `next_message` per step; # Sleeps: yes
pub(crate) fn peek_message(filter: MessageFilter, code: i32) -> Result<WinMessage, Empty> {
    let mut scanned = None;
    let found = super::modal::peek_unfiltered(|| loop {
        match step(filter, PM_NOREMOVE) {
            Some(Step::Found(message)) => return Some(message),
            Some(Step::Again) => continue,
            Some(Step::Empty(mark)) => { scanned = mark; return None; }
            None => return None,
        }
    }, |message| consumed(message, code), remove_message);
    found.ok_or(Empty { scanned })
}

/// PeekMessage(PM_REMOVE) of the first queued message numbered as `message`,
/// as a peeking loop takes off the queue a message it acted on.
/// # C: as one retrieval step; # Sleeps: yes
pub(crate) fn remove_message(message: WinMessage) {
    let _ = step(MessageFilter { hwnd: None, first: message.message, last: message.message }, PM_REMOVE);
}

/// What one retrieval step found.
enum Step {
    Found(WinMessage),
    /// The ladder or the queue consumed a message; retrieve again.
    Again,
    /// Nothing matches; raw input was examined through this mark.
    Empty(Option<u64>),
}

/// One retrieval: `Some(None)` when a filtered message was consumed by the
/// ladder or the hooks and the loop retrieves again. # Sleeps: yes
fn retrieve(filter: MessageFilter) -> Option<Option<WinMessage>> {
    let mut scanned = None;
    loop {
        match step(filter, PM_REMOVE)? {
            Step::Found(message) => return Some(Some(message)),
            Step::Again => return Some(None),
            Step::Empty(mark) => { scanned = mark.or(scanned); if !(Empty { scanned }).wait(filter) { return None; } }
        }
    }
}

/// Service sent work, timers and caret, run the front hardware message
/// through the ladder, then take (`PM_REMOVE`) or read (`PM_NOREMOVE`) the
/// front message matching `filter`. # Sleeps: yes
fn step(filter: MessageFilter, flags: u32) -> Option<Step> {
    let remove = flags & PM_REMOVE != 0;
    while send::pump_current() {}
    let now = timekeeper::monotonic_ns();
    let _ = caret::blink::expire_for_current(now);
    let tid = owner::current_tid()?;
    owner::with_state_mut(|state| state.expire_timers(now))?;
    let scope = hardware::Scope { hwnd: filter.hwnd.map_or(0, |hwnd| hwnd.raw() as u64), first: filter.first, last: filter.last, flags };
    let mut mark = None;
    let found = match hardware::process_scope_for_current(scope) {
        hardware::Stage::Again | hardware::Stage::Next(_) => return Some(Step::Again),
        // The translated view is what the loop sees; the raw event leaves the
        // queue only when the step removes.
        hardware::Stage::Prepared(selected) => owner::with_state_mut(|state| state.read_selected_for_thread(tid, selected.id, remove)
            .map(|_| selected.message))?,
        hardware::Stage::Drained(scanned) => { mark = Some(scanned); owner::with_state_mut(|state| state.peek_posted_for_thread(tid, filter, remove))? }
        hardware::Stage::Ready => owner::with_state_mut(|state| state.peek_posted_for_thread(tid, filter, remove))?,
    };
    Some(found.map_or(Step::Empty(mark), Step::Found))
}

/// `NtUserCallMsgFilter` on one retrieved message, offered with the time and
/// point its queue entry carried. # Sleeps: yes
fn consumed(message: WinMessage, code: i32) -> bool {
    let stamp = user_input::message_stamp_for_current();
    let mut record = msg_filter::encode(message, stamp.time, stamp.pt);
    winproc::call_msg_filter(code, &mut record)
}

/// Park on this thread's queue until sent work for it or a message matching
/// `filter` is queued past the raw input already examined, or the next timer
/// or caret deadline passes. False when the park was interrupted. # Sleeps: yes
fn park(filter: MessageFilter, scanned: Option<u64>) -> bool {
    let Some(cur) = sched::live::current().filter(|cur| cur.is_nt_personality()) else { return false; };
    let group = Arc::clone(&cur.thread_group);
    let tid = cur.tid as u64;
    use ipc::win32_window::queue_wait::RETRIEVAL_CLASSES;
    let Some((wait, deadline)) = super::live::with_entry(|entry, tid| {
        let mut state = entry.windows.lock();
        (state.queue_wait(tid, RETRIEVAL_CLASSES, RETRIEVAL_CLASSES), state.next_retrieval_deadline(tid))
    }) else { return false; };
    // SAFETY: park holds owned wait-list and thread-group references, takes
    // the GUI lock only inside the predicate and rechecks filtered readiness
    // after every wake before next_message retrieves.
    let outcome = unsafe { sched::live::wait_event_interruptible_until(&wait, deadline.unwrap_or(0), timekeeper::monotonic_ns, || {
        let mut entries = GUI.lock();
        entries.retain(|entry| entry.group.upgrade().is_some());
        entries.iter().find(|entry| entry.group.upgrade().is_some_and(|candidate| Arc::ptr_eq(&candidate, &group)))
            .is_some_and(|entry| entry.sent.has_for_tid(tid) || entry.windows.lock().has_message_since(tid, filter, scanned))
    }) };
    outcome == sched::task::WaitOutcome::Ready || outcome == sched::task::WaitOutcome::TimedOut
}
