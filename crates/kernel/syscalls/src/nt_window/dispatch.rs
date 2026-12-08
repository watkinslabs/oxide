use super::*;
#[path="retrieval_status.rs"] mod retrieval_status;


/// Dispatch one GUI call against the current NT process. `None` means this is
/// not a window service and lets the main NT dispatcher continue its ladder.
/// # C: O(N_process_gui_states + N_windows + N_wakeups)
pub fn dispatch(call: NtCall) -> Option<u64> {
    let operation = nt::decode_window(call).ok()?;
    let cur = sched::live::current()?;
    if !cur.is_nt_personality() { return Some(STATUS_INVALID_PARAMETER); }
    // Every default-procedure message has one owner.
    if let NtWindowCall::DefaultProc { hwnd, message, wparam, lparam } = operation {
        // This service's strings are wide.
        return Some(def_window_proc::for_current(hwnd, message, wparam, lparam, false));
    }
    if let NtWindowCall::BeginPaint { hwnd, rect } = operation { return Some(paint::begin(hwnd, rect)); }
    // SetFocus sends its notifications with no GUI lock held (`activation`).
    if let NtWindowCall::SetFocus { hwnd } = operation { return Some(activation::set_focus_for_current(hwnd)); }
    // The display is handed the band with no GUI lock held (`dwm_frame.rs`).
    if let NtWindowCall::ExtendFrame { hwnd, left, right, top, bottom } = operation { return Some(dwm_frame::extend_for_current(hwnd, left, right, top, bottom)); }
    // The display places the surface with no GUI lock held (`client_surface.rs`).
    if let NtWindowCall::ClientSurface { hwnd, xid, bind } = operation { return Some(client_surface::bind_for_current(hwnd, xid, bind)); }
    // Every post has one owner, which wakes the receiving process.
    if let NtWindowCall::Post { hwnd, message, wparam, lparam } = operation {
        return Some(match message_queue::post_message_current(hwnd, message, wparam, lparam as u64) {
            Ok(()) => STATUS_SUCCESS,
            Err(message_queue::PostError::QueueFull) => STATUS_QUOTA_EXCEEDED,
            Err(message_queue::PostError::SyncOnly) => STATUS_INVALID_PARAMETER,
            Err(message_queue::PostError::NoWindow) => STATUS_INVALID_HANDLE,
        });
    }
    // Destruction sends its messages with no GUI lock held (`destroy.rs`).
    if let NtWindowCall::Destroy { hwnd } = operation { return Some(destroy::destroy_for_current(hwnd)); }
    // Every show has one owner, which sends its messages with no GUI lock held.
    if let NtWindowCall::Show { hwnd, command } = operation {
        if valid_window(hwnd).is_none() { return Some(STATUS_INVALID_HANDLE); }
        return Some(show_window::show_for_current(hwnd, command));
    }
    let native = crate::nt_compositor::monitors_current().is_none();
    if native { native_input::install(); }
    let group = Arc::clone(&cur.thread_group);
    loop {
        let mut scanned = 0;
        if matches!(operation, NtWindowCall::Peek { .. } | NtWindowCall::Get { .. }) {
            crate::nt_gdi::flush_pending_for_current(false);
            let _ = caret::blink::expire_for_current(timekeeper::monotonic_ns());
            retrieval::pump();
            let acknowledged = match operation {
                NtWindowCall::Peek { hwnd, first, last, remove, .. } => retrieval_status::acknowledge(hwnd, first, last, remove),
                NtWindowCall::Get { hwnd, first, last, .. } => retrieval_status::acknowledge(hwnd, first, last, 0),
                _ => None,
            };
            if let Some(result) = acknowledged { return Some(result); }
            // Activation, the cursor and the double click are decided here,
            // on the way out of the queue and inside the window procedure,
            // not by whatever posted the raw input.
            match hardware::process_for_current(operation) {
                hardware::Stage::Again | hardware::Stage::Next(_) => continue,
                hardware::Stage::Ready => {}
                hardware::Stage::Drained(mark) => scanned = mark,
                hardware::Stage::Prepared(selected) => {
                    let hardware::Selected { id, message } = *selected;
                    if let Some(status) = hardware::deliver_for_current(operation, id, message) { return Some(status); }
                    continue;
                }
            }
        }
        // A new top-level window takes the creating thread's DPI awareness,
        // read before the lock its owner takes.
        let creation_dpi = matches!(operation, NtWindowCall::Create { .. }).then(super::creation_dpi_context_for_current);
        // The desktop window as a parent is no parent here, whichever owner
        // holds it (`31fl§6`); read before the lock as well.
        let desktop_parent = match operation { NtWindowCall::Create { parent, .. } => parent <= u64::from(u32::MAX) && super::desktop::is_desktop_window_for_current(parent as u32), _ => false };
        // The message-only top window as a parent makes a message-only window.
        let message_parent = match operation { NtWindowCall::Create { parent, .. } => parent != 0 && super::desktop::message_root_for_current().map(u64::from) == Some(parent), _ => false };
        let (result, wake, sleep) = {
            let mut entries = GUI.lock();
            let index = owner::entry_index(&mut entries, &group);
            entries[index].native = native;
            let wait = Arc::clone(&entries[index].wait);
            let state = &mut entries[index].windows.lock();
            state.expire_timers(timekeeper::monotonic_ns());
            match operation {
                // Answered before the lock by the one default window procedure.
                NtWindowCall::DefaultProc { .. } => return Some(STATUS_INVALID_PARAMETER),
                NtWindowCall::Create { parent, wndproc } => {
                    if parent > u32::MAX as u64 { return Some(STATUS_INVALID_HANDLE); }
                    // A top-level window names the desktop window as its
                    // parent, and the reference replaces that parent with
                    // none: the desktop belongs to no process, so a window
                    // parented to it is a window with no parent here.
                    let parent = if parent == 0 || desktop_parent || message_parent { None }
                        else { match ipc::win32_window::WindowId::from_raw(parent as u32) { Some(parent) => Some(parent), None => return Some(STATUS_INVALID_HANDLE) } };
                    let result = match state.create(cur.tid as u64, parent, wndproc) {
                        Ok(window) if message_parent && state.set_message_only(window).is_err() => { let _ = state.destroy(window); STATUS_INVALID_PARAMETER }
                        Ok(window) => { let _ = state.set_creation_dpi_context(window, creation_dpi.unwrap_or(0)); window.raw() as u64 }
                        Err(_) => STATUS_INVALID_PARAMETER };
                    state.note_queue_access(cur.tid as u64, timekeeper::monotonic_ns());
                    (Some(result), None, None)
                }
                // Answered before the lock by the one destruction owner.
                NtWindowCall::Destroy { .. } => return Some(STATUS_INVALID_PARAMETER),
                // Answered before the lock by the one post owner.
                NtWindowCall::Post { .. } => return Some(STATUS_INVALID_PARAMETER),
                NtWindowCall::Peek { message, hwnd, first, last, remove } => {
                    let Some(filter) = message_filter(state, hwnd, first, last) else { return Some(STATUS_INVALID_HANDLE); };
                    state.note_queue_access(cur.tid as u64, timekeeper::monotonic_ns());
                    if let Some(found) = state.peek_posted_with_flags(cur.tid as u64, filter, remove & !ipc::win32_window::queue_status::PM_REMOVE) {
                        if copy_message(message, found, state.message_stamp(cur.tid as u64)).is_err() { return Some(STATUS_INVALID_PARAMETER); }
                        if remove & ipc::win32_window::queue_status::PM_REMOVE != 0 { let _ = state.peek_posted_with_flags(cur.tid as u64, filter, remove); }
                        (Some(STATUS_SUCCESS), None, None)
                    } else { (Some(STATUS_NO_MORE_ENTRIES), None, None) }
                }
                NtWindowCall::Get { message, hwnd, first, last } => {
                    let Some(filter) = message_filter(state, hwnd, first, last) else { return Some(STATUS_INVALID_HANDLE); };
                    state.note_queue_access(cur.tid as u64, timekeeper::monotonic_ns());
                    match state.take_posted_for_thread(cur.tid as u64, filter) {
                        ipc::win32_window::QueueResult::Message(found) => {
                            // Which message a pump is handed decides everything
                            // downstream: an application that never receives
                            // WM_PAINT never calls BeginPaint and never draws,
                            // which is indistinguishable from one that received
                            // it and ignored it.
                            hardware::note_get(found);
                            if copy_message(message, found, state.message_stamp(cur.tid as u64)).is_err() { return Some(STATUS_INVALID_PARAMETER); }
                            (Some(STATUS_SUCCESS), None, None)
                        }
                        ipc::win32_window::QueueResult::Quit(code) => {
                            crate::wintrace::get_message(0, u64::from(ipc::win32_window::WM_QUIT));
                            if copy_message(message, ipc::win32_window::WinMessage { hwnd: None, message: ipc::win32_window::WM_QUIT, wparam: code as u64, lparam: 0 }, state.message_stamp(cur.tid as u64)).is_err() { return Some(STATUS_INVALID_PARAMETER); }
                            (Some(0), None, None)
                        }
                        ipc::win32_window::QueueResult::Empty => {
                            // A drained queue that still owes a paint means the
                            // damage exists but the paint selection rejected it,
                            // which no other trace can tell from no damage at all.
                            trace_idle(state, cur.tid as u64);
                            (None, None, Some((wait, filter)))
                        }
                    }
                }
                NtWindowCall::PostQuit { code } => {
                    state.post_quit(cur.tid as u64, code);
                    (Some(STATUS_SUCCESS), Some(wait), None)
                }
                // Answered before the lock by the one activation owner.
                NtWindowCall::SetFocus { .. } => return Some(STATUS_INVALID_PARAMETER),
                NtWindowCall::InjectKey { key, pressed, repeat } => {
                    if pressed > 1 || repeat > 1 { return Some(STATUS_INVALID_PARAMETER); }
                    let result = match state.post_key(cur.tid as u64, key, pressed != 0, repeat != 0) {
                        Ok(()) => STATUS_SUCCESS,
                        Err(ipc::win32_window::WindowError::NoFocus) => STATUS_INVALID_HANDLE,
                        Err(ipc::win32_window::WindowError::WrongThread) => STATUS_INVALID_PARAMETER,
                        Err(ipc::win32_window::WindowError::QueueFull) => STATUS_QUOTA_EXCEEDED,
                        Err(_) => STATUS_INVALID_HANDLE,
                    };
                    (Some(result), Some(wait), None)
                }
                NtWindowCall::SetTimer { hwnd, id, timeout_ms, proc } => {
                    if hwnd > u32::MAX as u64 || id == 0 { return Some(STATUS_INVALID_PARAMETER); }
                    let window = if hwnd == 0 { None } else { Some(match ipc::win32_window::WindowId::from_raw(hwnd as u32) { Some(window) => window, None => return Some(STATUS_INVALID_HANDLE) }) };
                    let result = match state.set_timer(cur.tid as u64, window, ipc::win32_window::WM_TIMER, id, timeout_ms, proc, timekeeper::monotonic_ns()) {
                        Ok(value) => value,
                        Err(_) => STATUS_INVALID_HANDLE,
                    };
                    (Some(result), None, None)
                }
                NtWindowCall::KillTimer { hwnd, id } => {
                    if hwnd > u32::MAX as u64 || id == 0 { return Some(STATUS_INVALID_PARAMETER); }
                    let window = if hwnd == 0 { None } else { Some(match ipc::win32_window::WindowId::from_raw(hwnd as u32) { Some(window) => window, None => return Some(STATUS_INVALID_HANDLE) }) };
                    (Some(state.kill_timer(cur.tid as u64, window, ipc::win32_window::WM_TIMER, id) as u64), None, None)
                }
                NtWindowCall::GetRect { hwnd, rect } => {
                    let Some(window) = ipc::win32_window::WindowId::from_raw(hwnd as u32) else { return Some(STATUS_INVALID_HANDLE); };
                    let Some(value) = state.rect(window) else { return Some(STATUS_INVALID_HANDLE); };
                    let native = [value.left.to_le_bytes(), value.top.to_le_bytes(), value.right.to_le_bytes(), value.bottom.to_le_bytes()];
                    let mut bytes = [0u8; 16];
                    for (index, field) in native.iter().enumerate() { bytes[index * 4..index * 4 + 4].copy_from_slice(field); }
                    if uaccess::copy_to_user(rect.as_u64(), &bytes).is_err() { return Some(STATUS_INVALID_PARAMETER); }
                    (Some(STATUS_SUCCESS), None, None)
                }
                NtWindowCall::SetRect { hwnd, rect } => {
                    let Some(window) = ipc::win32_window::WindowId::from_raw(hwnd as u32) else { return Some(STATUS_INVALID_HANDLE); };
                    let mut bytes = [0u8; 16];
                    if uaccess::copy_from_user(&mut bytes, rect.as_u64()).is_err() { return Some(STATUS_INVALID_PARAMETER); }
                    let field = |index: usize| i32::from_le_bytes(bytes[index * 4..index * 4 + 4].try_into().unwrap());
                    let value = ipc::win32_window::WindowRect { left: field(0), top: field(1), right: field(2), bottom: field(3) };
                    (Some(match state.set_rect(window, value) { Ok(()) => STATUS_SUCCESS, Err(_) => STATUS_INVALID_HANDLE }), None, None)
                }
                NtWindowCall::SetRectValues { hwnd, left, top, right, bottom } => {
                    let Some(window) = valid_window(hwnd) else { return Some(STATUS_INVALID_HANDLE); };
                    let value = ipc::win32_window::WindowRect { left, top, right, bottom };
                    (Some(match state.set_rect(window, value) { Ok(()) => STATUS_SUCCESS, Err(_) => STATUS_INVALID_HANDLE }), None, None)
                }
                NtWindowCall::GetText { hwnd, text, count } => {
                    let Some(window) = valid_window(hwnd) else { return Some(STATUS_INVALID_HANDLE); };
                    let Some(value) = state.text(window) else { return Some(STATUS_INVALID_HANDLE); };
                    let limit = count.saturating_sub(1) as usize;
                    let copied = value.len().min(limit);
                    for (index, unit) in value.iter().take(copied).enumerate() {
                        let bytes = unit.to_le_bytes();
                        let Some(address) = text.as_u64().checked_add(index as u64 * 2) else { return Some(STATUS_INVALID_PARAMETER); };
                        if uaccess::copy_to_user(address, &bytes).is_err() { return Some(STATUS_INVALID_PARAMETER); }
                    }
                    if count != 0 {
                        let address = text.as_u64().checked_add(copied as u64 * 2).unwrap_or(0);
                        if address == 0 || uaccess::copy_to_user(address, &[0, 0]).is_err() { return Some(STATUS_INVALID_PARAMETER); }
                    }
                    (Some(copied as u64), None, None)
                }
                NtWindowCall::SetText { hwnd, text } => {
                    let Some(window) = valid_window(hwnd) else { return Some(STATUS_INVALID_HANDLE); };
                    let Some(value) = def_window_proc::text::read_caller_text(text.as_u64(), false) else { return Some(STATUS_INVALID_PARAMETER); };
                    if state.set_text(window, &value).is_err() { return Some(STATUS_INVALID_PARAMETER); }
                    (Some(STATUS_SUCCESS), None, None)
                }
                NtWindowCall::GetClientRect { hwnd, rect } => {
                    let Some(window) = valid_window(hwnd) else { return Some(STATUS_INVALID_HANDLE); };
                    let Some(value) = state.client_rect(window) else { return Some(STATUS_INVALID_HANDLE); };
                    (Some(copy_rect(rect, value)), None, None)
                }
                NtWindowCall::GetParent { hwnd } => {
                    let Some(window) = valid_window(hwnd) else { return Some(STATUS_INVALID_HANDLE); };
                    let Some(record) = state.get(window) else { return Some(STATUS_INVALID_HANDLE); };
                    (Some(record.parent.map(|parent| parent.raw() as u64).unwrap_or(0)), None, None)
                }
                // Answered before the lock by their one owners.
                NtWindowCall::Show { .. } | NtWindowCall::ExtendFrame { .. } | NtWindowCall::ClientSurface { .. } => return Some(STATUS_INVALID_PARAMETER),
                NtWindowCall::Invalidate { hwnd, rect, erase } => {
                    let Some(window) = valid_window(hwnd) else { return Some(STATUS_INVALID_HANDLE); };
                    let requested = rect.and_then(|pointer| read_rect(pointer));
                    if rect.is_some() && requested.is_none() { return Some(STATUS_INVALID_PARAMETER); }
                    (Some(match state.invalidate_rect(window, requested, erase) { Ok(()) => STATUS_SUCCESS, Err(_) => STATUS_INVALID_HANDLE }), None, None)
                }
                NtWindowCall::BeginPaint { hwnd, rect } => {
                    let _ = (hwnd, rect);
                    return Some(STATUS_INVALID_PARAMETER);
                }
                NtWindowCall::EndPaint { hwnd } => {
                    let Some(window) = valid_window(hwnd) else { return Some(STATUS_INVALID_HANDLE); };
                    (Some(match state.end_paint(window) { Ok(()) => STATUS_SUCCESS, Err(_) => STATUS_INVALID_HANDLE }), None, None)
                }
            }
        };
        if let (NtWindowCall::Create { parent, .. }, Some(&hwnd)) = (&operation, result.as_ref()) {
            if hwnd != STATUS_INVALID_PARAMETER && hwnd != STATUS_INVALID_HANDLE {
                return Some(create::create_window_for_current(hwnd, CreateStructArgs::empty(*parent), CreateReturnConvention::NativeStatus, show_window::policy::SW_SHOW));
            }
        }
        if let Some(wait) = wake { wait.wake_all(); }
        let published = if result.is_some_and(|status| status <= 1) {
            match operation {
                NtWindowCall::SetText { hwnd, .. } => bridge::publish_title_current(hwnd),
                NtWindowCall::SetRect { hwnd, .. } | NtWindowCall::SetRectValues { hwnd, .. } => bridge::publish_geometry_current(hwnd),
                _ => Ok(()),
            }
        } else { Ok(()) };
        if published.is_err() { return Some(STATUS_INVALID_PARAMETER); }
        if matches!(operation, NtWindowCall::Peek { .. }) && result == Some(STATUS_NO_MORE_ENTRIES) {
            crate::nt_gdi::flush_pending_for_current(true);
        }
        if let Some(result) = result { return Some(result); }
        let Some((wait, filter)) = sleep else { return Some(STATUS_NO_MORE_ENTRIES); };
        crate::nt_gdi::flush_pending_for_current(true);
        // A GetMessage that finds nothing is a thread waiting for input; a
        // process creator's input-idle wait ends here, not at its timeout.
        drag::mark_idle_for_current();
        let deadline = caret::blink::retrieval_deadline_for_current().unwrap_or(0);
        // SAFETY: GUI snapshots are released before dispatch parks on the owned process wait list.
        let outcome = unsafe { sched::live::wait_event_interruptible_until(&wait, deadline, timekeeper::monotonic_ns, || {
            let mut entries = GUI.lock();
            entries.retain(|entry| entry.group.upgrade().is_some());
            entries.iter_mut().find(|entry| entry.group.upgrade().is_some_and(|candidate| Arc::ptr_eq(&candidate, &group)))
                .is_some_and(|entry| {
                    entry.sent.has_for_tid(cur.tid as u64)
                        || entry.windows.lock().has_message_since(cur.tid as u64, filter, Some(scanned))
                        || entry.windows.lock().quit_pending(cur.tid as u64)
                })
        }) };
        if outcome == sched::task::WaitOutcome::TimedOut { continue; }
        if outcome != sched::task::WaitOutcome::Ready { return Some(STATUS_ALERTED); }
    }
}

/// Damage still owed when a retrieval finds nothing to hand over, bounded so a
/// running system stays quiet. # C: O(N_dirty * N_windows)
fn trace_idle(state: &ipc::win32_window::WindowManager, tid: u64) {
    use core::sync::atomic::{AtomicU32, Ordering};
    static BUDGET: AtomicU32 = AtomicU32::new(0);
    let dirty = state.dirty_windows();
    if dirty.is_empty() || BUDGET.fetch_add(1, Ordering::Relaxed) >= 100 { return; }
    klog::write_raw(b"[WINDOWS-IDLE-DAMAGE] tid="); klog::write_hex_u64(tid);
    for window in dirty {
        klog::write_raw(b" hwnd="); klog::write_hex_u64(window.raw() as u64);
        klog::write_raw(b"/owner="); klog::write_hex_u64(state.get(window).map(|record| record.owner_tid).unwrap_or(0));
        klog::write_raw(b"/visible="); klog::write_hex_u64(state.get(window).is_some_and(|record| record.is_visible()) as u64);
    }
    klog::write_raw(b"\n");
}
