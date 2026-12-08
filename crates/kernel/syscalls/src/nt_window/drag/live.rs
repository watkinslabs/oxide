//! Live routing for the drag-detect, drag-transfer and input-idle ordinals
//! against the canonical desktop window owner.
use super::super::*;
use crate::nt_wine_window::drag_raw::{self, DragStep, IdleWake};
use crate::nt_wine_window::queue_raw::wait;
use ipc::win32_window::{MessageFilter, WM_MOUSEHWHEEL, WM_MOUSEMOVE};

const FALSE: u64 = 0;
const TRUE: u64 = 1;
/// A pseudo-handle naming the caller's own process.
const CURRENT_PROCESS: u64 = u64::MAX;

/// Route one drag or input-idle ordinal. # C: O(1) plus the arm's own cost
pub(crate) fn route(ordinal: u64, args: &[u64]) -> Option<u64> {
    let arg = |index: usize| args.get(index).copied().unwrap_or(0);
    match ordinal {
        drag_raw::DRAG_DETECT => Some(drag_detect(arg(0), arg(1) as i32, arg(2) as i32)),
        drag_raw::DRAG_OBJECT => Some(drag_raw::DRAG_OBJECT_NONE),
        drag_raw::WAIT_FOR_INPUT_IDLE => Some(wait_for_input_idle(arg(0), arg(1) as u32)),
        _ => None,
    }
}

/// One non-display metric, from the same canonical owner every metric query
/// reads. # C: O(1)
fn metric(index: i32) -> i32 { ipc::win32_gdi::system_metric_default(index).unwrap_or(0) }

/// Track one press until the pointer leaves the drag square or the button
/// comes up. The coordinates are client relative, as the reference's are.
/// A press whose button is already up is no gesture at all.
/// # C: O(N_queued mouse messages); # Sleeps: yes
fn drag_detect(hwnd: u64, x: i32, y: i32) -> u64 {
    let state = keyboard::get_key_state_current(drag_raw::VK_LBUTTON as u64) as u16;
    if !drag_raw::left_button_down(state) { return FALSE; }
    let rect = drag_raw::drag_rect(x, y, metric(drag_raw::SM_CXDRAG), metric(drag_raw::SM_CYDRAG));
    user_input::set_capture_for_current(hwnd, 0);
    let filter = MessageFilter { hwnd: None, first: WM_MOUSEMOVE, last: WM_MOUSEHWHEEL };
    loop {
        // The one modal retrieval: the capture's client point, as the
        // reference's PeekMessage hands it. An interrupted park leaves the
        // gesture: a kernel loop may not ignore a pending signal the way the
        // reference's user-mode loop does.
        let Some(message) = message_queue::modal_live::next_message(filter, None) else {
            user_input::release_capture_for_current();
            return FALSE;
        };
        match drag_raw::drag_step(message.message, message.lparam, rect) {
            DragStep::Released => { user_input::release_capture_for_current(); return FALSE; }
            DragStep::Escaped => { user_input::release_capture_for_current(); return TRUE; }
            DragStep::Continue => {}
        }
    }
}

/// Set the calling process's input-idle event: it has drained its input.
/// The event is manual reset and reset by nothing; setting it wakes only the
/// waits registered on it, outside the GUI lock. # C: O(N_nt_processes + N_waits)
pub(crate) fn mark_idle_for_current() {
    let Some(cur) = sched::live::current().filter(|task| task.is_nt_personality()) else { return; };
    let group = Arc::clone(&cur.thread_group);
    let Some(idle) = idle_event(&group) else { return; };
    if let Some(event) = idle.event().filter(|event| !event.is_signaled()) { event.set(); }
}

/// The input-idle event of `group`'s process record, created with the record.
/// # C: O(N_nt_processes)
fn idle_event(group: &Arc<sched::thread_group::ThreadGroup>) -> Option<Arc<sched::nt_object::NtObject>> {
    if group.group_exit_status().is_some() { return None; }
    let mut entries = GUI.lock();
    let index = crate::nt_window::owner::entry_index(&mut entries, group);
    Some(Arc::clone(&entries[index].idle))
}

/// Resolve the named process, then wait until it drains its input, ends, or
/// the caller's timeout expires. A process that has already ended, and one
/// already idle, both report success immediately.
/// # C: O(N_nt_processes); # Sleeps: yes
fn wait_for_input_idle(process: u64, timeout_ms: u32) -> u64 {
    let Some(cur) = sched::live::current().filter(|task| task.is_nt_personality()) else {
        return drag_raw::idle_result(IdleWake::Failed);
    };
    let target = if process == CURRENT_PROCESS { Arc::clone(&cur.thread_group) } else {
        let table = cur.thread_group.nt_handles();
        let Ok(task) = crate::nt_process_handles::process_task(process, table,
            crate::nt_process_handles::PROCESS_QUERY_INFORMATION_ACCESS) else {
            return drag_raw::idle_result(IdleWake::Failed);
        };
        Arc::clone(&task.thread_group)
    };
    drag_raw::idle_result(wait_group_input_idle(target, timeout_ms))
}

/// Wait until `target` drains its input, ends, or `timeout_ms` passes: one
/// wait on the process and its idle event, with sent work for the calling
/// thread, as the reference's wait names the process handle with the idle
/// event and the sent-message class. The calling thread parks on its own
/// queue, which both objects' wait blocks and its sent work wake, so a
/// process that dies before going idle ends the wait at once. The
/// desktop-process launch waits on the process it started through this same
/// owner (`31fl§6`). Sends to the waiting thread run during the wait.
/// # C: O(N_nt_processes); # Sleeps: yes
pub(crate) fn wait_group_input_idle(target: Arc<sched::thread_group::ThreadGroup>, timeout_ms: u32) -> IdleWake {
    let Some(waiter) = sent_wait() else { return IdleWake::Failed; };
    // Registered before the first check, so an end or an idle racing it is observed.
    let Some(process) = sched::nt_object::watch_process(&target, &waiter) else { return IdleWake::ProcessEnded; };
    let Some(idle) = idle_event(&target) else { return IdleWake::ProcessEnded; };
    let Some(_idle_block) = sched::nt_object::watch_object(&idle, &waiter) else { return IdleWake::Failed; };
    let ended = |group: &Arc<sched::thread_group::ThreadGroup>| group.group_exit_status().is_some() || process.object().is_signaled();
    let start = timekeeper::monotonic_ns();
    let deadline = wait::deadline_ns(start, timeout_ms);
    loop {
        if ended(&target) { return IdleWake::ProcessEnded; }
        if idle.is_signaled() { return IdleWake::Idle; }
        // Sends to this thread run while it waits, as the reference's wait
        // on QS_SENDMESSAGE does: a child sending to its launcher would
        // otherwise never go idle.
        if super::super::send::pump_current() { continue; }
        let now = timekeeper::monotonic_ns();
        let elapsed = now.saturating_sub(start).saturating_div(1_000_000);
        if drag_raw::idle_expired(timeout_ms, elapsed) || deadline.is_some_and(|limit| now >= limit) {
            return IdleWake::TimedOut;
        }
        let group = Arc::clone(&target);
        // SAFETY: wait_group_input_idle owns the queue list, both wait
        // blocks and the thread-group and event references for the whole
        // park and rechecks the idle event and the process's end after every wake.
        let outcome = unsafe { sched::live::wait_event_interruptible_until(&waiter, deadline.unwrap_or(0), timekeeper::monotonic_ns,
            || ended(&group) || idle.is_signaled() || super::super::send::has_current()) };
        if outcome != sched::task::WaitOutcome::Ready && outcome != sched::task::WaitOutcome::TimedOut {
            return IdleWake::Failed;
        }
    }
}

/// The calling thread's queue list, set to wait for sent work.
/// # C: O(N_nt_processes + N_queues)
fn sent_wait() -> Option<Arc<sched::live::WaitList>> {
    use ipc::win32_window::QS_SENDMESSAGE;
    let cur = sched::live::current()?;
    let group = Arc::clone(&cur.thread_group);
    let mut entries = GUI.lock();
    let index = crate::nt_window::owner::entry_index(&mut entries, &group);
    let list = entries[index].windows.lock().queue_wait(cur.tid as u64, QS_SENDMESSAGE, QS_SENDMESSAGE);
    Some(list)
}
