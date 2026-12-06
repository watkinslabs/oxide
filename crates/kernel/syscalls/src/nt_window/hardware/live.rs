//! Drive the retrieval-time hardware ladder one step at a time.
//!
//! Every call the ladder makes enters a window procedure synchronously. The
//! ladder's position stays in the process GUI entry across each call, so a
//! retrieval nested inside that procedure finds the parked ladder and carries
//! it on rather than preparing the message a second time.
use super::context;
use super::super::GUI;
use super::super::send;
use alloc::sync::Arc;
use alloc::boxed::Box;
use alloc::vec::IntoIter;
use ipc::win32_window::hardware::{self, ClickUpdate, Ladder, LadderStep, MouseOutcome, ProcCall, Route};
use ipc::win32_window::{MessageFilter, WinMessage, WindowId};
use syscall::nt::NtWindowCall;

/// The ladder one thread has parked while a window procedure runs.
pub(crate) struct PendingLadder { id: u64, ladder: Ladder, prepared: WinMessage,
    /// The queued message was already taken off the queue, so the end of the
    /// ladder has nothing left to deliver or drop.
    dropped: bool }

/// The nonclient hit test of one pointer message, parked while the window
/// procedure answers it. Nothing about the message is decided until it does:
/// the answer picks the nonclient renumbering, the client translation, the
/// double-click eligibility and the filter the message is tested against.
pub(crate) struct HitProbe { id: u64, queued: WinMessage, window: WindowId, remove: bool, filter: MessageFilter,
    modal: bool, menu_mode: bool, owner_tried: bool, time_ms: u32, double_click_ms: u32, candidates: IntoIter<WindowId>, answer: Option<Result<u64, ()>> }

/// What one thread has parked in the retrieval-time hardware stage.
pub(crate) enum PendingHardware {
    /// The `WM_NCHITTEST` send that has to answer before a pointer message
    /// can be prepared.
    HitTest { tid: u64, probe: HitProbe },
    /// The notify/activate/cursor ladder of a message already prepared.
    Ladder { tid: u64, state: PendingLadder },
}

impl PendingHardware {
    /// # C: O(1)
    fn tid(&self) -> u64 { match self { Self::HitTest { tid, .. } | Self::Ladder { tid, .. } => *tid } }
}

/// The transient handoff owns its payload below the general dispatcher frame.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Selected { pub id: u64, pub message: WinMessage }

/// What the retrieval does once the stage has had its turn.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum Stage {
    /// Nothing to process, or the message is ready: carry on into the queue.
    Ready,
    /// All eligible raw input was examined through this queue watermark.
    Drained(u64),
    /// Internal scan continuation; process_for_current consumes this stage.
    Next(u64),
    /// A translated retrieval view; the queue retains the raw event.
    Prepared(Box<Selected>),
    /// The message was consumed here; retrieve again.
    Again,
}

fn current_tid() -> Option<u64> { sched::live::current().filter(|task| task.is_nt_personality()).map(|task| task.tid as u64) }

fn with_entry<R>(f: impl FnOnce(&mut super::super::GuiEntry) -> R) -> Option<R> {
    let cur = sched::live::current()?;
    let mut entries = GUI.lock();
    let entry = entries.iter_mut().find(|entry| entry.group.ptr_eq(&Arc::downgrade(&cur.thread_group)))?;
    Some(f(entry))
}

/// Take the calling thread's parked ladder; exactly one driver owns it.
/// # C: O(N_process_gui_states)
fn take() -> Option<PendingHardware> {
    let tid = current_tid()?;
    let parked = with_entry(|entry| entry.hardware.take()).flatten()?;
    if parked.tid() == tid { return Some(parked); }
    let _ = with_entry(|entry| entry.hardware = Some(parked));
    None
}

/// # C: O(N_process_gui_states)
fn put(parked: PendingHardware) { let _ = with_entry(|entry| entry.hardware = Some(parked)); }

/// # C: O(N_process_gui_states)
fn record(result: Result<u64, ()>) {
    let Some(mut parked) = take() else { return; };
    match &mut parked {
        PendingHardware::HitTest { probe, .. } => probe.answer = Some(result),
        PendingHardware::Ladder { state, .. } => state.ladder.call_result(result),
    }
    put(parked);
}

/// Process the message at the front of this thread's queue before the
/// retrieval hands it over. # C: O(N_windows + N_sends); # Sleeps: yes
pub(crate) fn process_for_current(operation: NtWindowCall) -> Stage {
    let scope = match operation {
        NtWindowCall::Peek { hwnd, first, last, remove, .. } => Scope { hwnd, first, last, flags: remove },
        NtWindowCall::Get { hwnd, first, last, .. } => Scope { hwnd, first, last, flags: ipc::win32_window::queue_status::PM_REMOVE },
        _ => return Stage::Ready,
    };
    process_scope_for_current(scope)
}

/// The window, message range and `PM_*` flags one retrieval asks for.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Scope { pub hwnd: u64, pub first: u32, pub last: u32, pub flags: u32 }

/// As `process_for_current`, for a retrieval the kernel itself makes (a
/// modal loop's). # C: O(N_windows + N_sends); # Sleeps: yes
pub(crate) fn process_scope_for_current(scope: Scope) -> Stage {
    let mut after = 0;
    loop {
        let stage = if let Some(parked) = take() { put(parked); drive() }
            else { begin(scope, after).unwrap_or(Stage::Ready) };
        match stage { Stage::Next(id) => after = id, stage => return stage }
    }
}

/// Prepare the front hardware message; a message that needs a ladder parks
/// it and drives it to its end. # C: O(N_windows + N_classes) plus the ladder
/// # Sleeps: yes
fn begin(scope: Scope, after: u64) -> Option<Stage> {
    let Scope { hwnd, first, last, flags } = scope;
    let remove=flags&ipc::win32_window::queue_status::PM_REMOVE!=0;
    let tid = current_tid()?;
    let time_ms = (timekeeper::monotonic_ns() / 1_000_000) as u32;
    // Read outside the GUI lock: the settings owner is a sibling lock of the
    // same class, and no path may hold one while taking the other.
    let double_click_ms = super::super::USER_SETTINGS.lock().double_click_ms();
    let (stage, parked) = with_entry(|entry| {
        let filter = super::super::message_filter(&entry.windows.lock(), hwnd, first, last)?;
        let (id, queued, hardware_origin) = match entry.windows.lock().inspect_retrieval_with_flags(tid, filter, after, flags) {
            Ok(selected) => selected,
            Err(mark) => return Some((Stage::Drained(mark), None)),
        };
        if !hardware_origin { return None; }
        let window = queued.hwnd?;
        let menu_mode = entry.menu_tracking.is_some();
        let modal = menu_mode || entry.windows.lock().move_size_window().is_some();
        // A declined entry is selected again by every later scan, stranding
        // all hardware input queued behind it (`hardware::route`).
        match hardware::route(queued.message)? {
            Route::Raw => Some((prepared_view(entry, tid, id, queued), None)),
            Route::Keyboard => Some(keyboard(entry, tid, id, window, queued, modal, remove, filter)),
            Route::Mouse => Some(pointer(entry, tid, id, window, queued, modal, menu_mode, remove, filter, time_ms, double_click_ms)),
        }
    })??;
    let Some(parked) = parked else { return Some(stage); };
    put(parked);
    Some(drive())
}

/// A keyboard message makes at most one message of its own and is then handed
/// over unchanged apart from its generic virtual key. # C: O(N_windows)
fn keyboard(entry: &mut super::super::GuiEntry, tid: u64, id: u64, window: WindowId, queued: WinMessage, modal: bool,
    remove: bool, filter: MessageFilter) -> (Stage, Option<PendingHardware>) {
    let ctx = context::key_context(&entry.windows.lock(), window, modal, remove, filter);
    let prepared = hardware::prepare_key(queued, &ctx);
    if prepared.outcome == hardware::KeyOutcome::Filtered {
        super::trace::filtered(id, prepared.message, filter);
        return (Stage::Next(id), None);
    }
    if let Some(extra) = prepared.extra {
        // A posted extra joins the queue behind the key it came from; a sent
        // one has to enter the window procedure, which only the ladder can do.
        if extra.post { post(entry, extra.call); }
        else { return (PARKED, Some(sent_extra(tid, id, prepared.message, extra.call, false))); }
    }
    (prepared_view(entry, tid, id, prepared.message), None)
}

/// A pointer message is hit-tested before anything else: the reference sends
/// `WM_NCHITTEST` on the screen point the queue carries and decides the rest
/// from the answer. Only a window holding the capture skips the send, taking
/// the click as a client one. # C: O(N_windows)
fn pointer(entry: &mut super::super::GuiEntry, tid: u64, id: u64, window: WindowId, queued: WinMessage, modal: bool,
    menu_mode: bool, remove: bool, filter: MessageFilter, time_ms: u32, double_click_ms: u32) -> (Stage, Option<PendingHardware>) {
    let (x, y) = hardware::split_point(queued.lparam);
    let captured = entry.windows.lock().capture_window();
    let candidates = if captured.is_some() { alloc::vec::Vec::new() } else { entry.windows.lock().windows_in_scope(window, x, y) };
    let mut probe = HitProbe { id, queued, window, remove, filter, modal, menu_mode, time_ms, double_click_ms,
        owner_tried: false, candidates: candidates.into_iter(), answer: None };
    if let Some(capture) = captured {
        probe.window = capture;
        return decide(entry, tid, probe, ipc::win32_window::HTCLIENT);
    }
    next_candidate(entry, tid, probe)
}

/// Continue the snapshot in z-order after a transparent or destroyed candidate.
/// # C: O(N_candidates * N_windows)
fn next_candidate(entry: &mut super::super::GuiEntry, tid: u64, mut probe: HitProbe) -> (Stage, Option<PendingHardware>) {
    loop {
        let window = match probe.candidates.next() {
            Some(window) => window,
            None if !probe.owner_tried => {
                probe.owner_tried = true;
                let Some(scope) = probe.queued.hwnd else { break; };
                let state = entry.windows.lock();
                let Some(owner) = state.window_relative(scope, ipc::win32_window::styles::GW_OWNER) else { break; };
                if state.window_relative(scope, ipc::win32_window::styles::GW_HWNDNEXT) != Some(owner)
                    || state.get(owner).is_none_or(|record| record.owner_tid != tid) { break; }
                let (x, y) = hardware::split_point(probe.queued.lparam);
                probe.candidates = state.windows_in_scope(owner, x, y).into_iter();
                drop(state);
                continue;
            }
            None => break,
        };
        let Some(record) = entry.windows.lock().get(window) else { continue; };
        probe.window = window;
        probe.answer = None;
        if record.owner_tid != tid { break; }
        if record.style & ipc::win32_window::styles::WS_DISABLED != 0 {
            return decide(entry, tid, probe, ipc::win32_window::HTERROR);
        }
        return (PARKED, Some(PendingHardware::HitTest { tid, probe }));
    }
    let _ = entry.windows.lock().read_selected_for_thread(tid, probe.id, true);
    (Stage::Again, None)
}

/// Prepare one pointer message against the hit-test code its window answered.
/// # C: O(N_windows + N_classes)
fn decide(entry: &mut super::super::GuiEntry, tid: u64, probe: HitProbe, hit_test: i32) -> (Stage, Option<PendingHardware>) {
    let HitProbe { id, queued, window, remove, filter, modal, menu_mode, time_ms, double_click_ms, .. } = probe;
    let foreign = entry.windows.lock().get(window).is_none_or(|record| record.owner_tid != tid);
    if foreign {
        let _ = entry.windows.lock().read_selected_for_thread(tid, id, true);
        return (Stage::Again, None);
    }
    super::trace::hit(id, queued, window, hit_test, remove);
    // The hover timer reads the last pointer message's window and hit test.
    entry.windows.lock().note_mouse_window(tid, window, hit_test, hardware::split_point(queued.lparam));
    let target = WinMessage { hwnd: Some(window), ..queued };
    if !entry.windows.lock().matches_message(MessageFilter { first: 0, last: 0, ..filter }, target) {
        super::trace::filtered(id, target, filter);
        return (Stage::Next(id), None);
    }
    let ctx = context::mouse_context(&entry.windows.lock(), window, hit_test, menu_mode, modal, time_ms, double_click_ms, remove, filter);
    let prepared = hardware::prepare_mouse(WinMessage { hwnd: Some(window), ..queued }, entry.last_click, &ctx);
    match prepared.click {
        ClickUpdate::Keep => {}
        ClickUpdate::Store(record) => entry.last_click = Some(record),
        ClickUpdate::Clear => entry.last_click = None,
    }
    match prepared.outcome {
        MouseOutcome::Filtered => { super::trace::filtered(id, prepared.message, filter); (Stage::Next(id), None) }
        MouseOutcome::ErrorCursor => {
            let call = ProcCall { hwnd: window.raw(), message: ipc::win32_window::WM_SETCURSOR, wparam: window.raw() as u64,
                lparam: hardware::make_hit_param(prepared.hit_test, prepared.origin) };
            let _ = entry.windows.lock().read_selected_for_thread(tid, id, true);
            (PARKED, Some(sent_extra(tid, id, prepared.message, call, true)))
        }
        MouseOutcome::Deliver => (prepared_view(entry, tid, id, prepared.message), None),
        MouseOutcome::Ladder => {
            let Some(ladder) = context::ladder_context(&entry.windows.lock(), &prepared.message, prepared.origin,
                prepared.hit_test, queued.lparam) else { return (Stage::Ready, None); };
            (PARKED, Some(PendingHardware::Ladder { tid,
                state: PendingLadder { id, ladder: Ladder::new(ladder), prepared: prepared.message, dropped: false } }))
        }
    }
}

/// The stage paired with a parked ladder; `begin` drives the ladder instead.
const PARKED: Stage = Stage::Ready;

/// A ladder that exists only to make one call and then deliver, which is what
/// an error hit and a sent keyboard extra both are. # C: O(1)
fn sent_extra(tid: u64, id: u64, prepared: WinMessage, call: ProcCall, dropped: bool) -> PendingHardware {
    PendingHardware::Ladder { tid, state: PendingLadder { id, ladder: Ladder::single(call), prepared, dropped } }
}

/// Return a translated view without overwriting the selected raw message.
/// # C: O(N_queued)
fn prepared_view(entry: &mut super::super::GuiEntry, tid: u64, id: u64, message: WinMessage) -> Stage {
    if entry.windows.lock().read_selected_for_thread(tid, id, false).is_none() { return Stage::Again; }
    super::trace::prepared(id, message);
    Stage::Prepared(Box::new(Selected { id, message }))
}

/// # C: O(N_queued)
fn post(entry: &mut super::super::GuiEntry, call: ProcCall) {
    let Some(window) = WindowId::from_raw(call.hwnd) else { return; };
    let _ = entry.windows.lock().post_to_window(window, WinMessage { hwnd: Some(window), message: call.message,
        wparam: call.wparam, lparam: call.lparam });
}

/// Perform ladder steps until the ladder ends.
/// # C: O(N_steps * (N_windows + N_sends)) plus the procedures; # Sleeps: yes
fn drive() -> Stage {
    loop {
        let Some(parked) = take() else { return Stage::Ready; };
        let (tid, mut state) = match parked {
            PendingHardware::HitTest { tid, probe } => {
                match probe.answer {
                    // The window procedure has not been entered yet.
                    None => {
                        let Some(proc_call) = hardware::hit_test_call(probe.window.raw(), probe.queued.lparam, false) else { return Stage::Ready; };
                        put(PendingHardware::HitTest { tid, probe });
                        enter(proc_call);
                        continue;
                    }
                    Some(result) => {
                        let hit = context::hit_code(result);
                        if hit == ipc::win32_window::HTTRANSPARENT {
                            super::trace::hit(probe.id, probe.queued, probe.window, hit, probe.remove);
                        }
                        let Some((stage, parked)) = with_entry(|entry| {
                            if hit == ipc::win32_window::HTTRANSPARENT { next_candidate(entry, tid, probe) }
                            else { decide(entry, tid, probe, hit) }
                        }) else { return Stage::Ready; };
                        match parked { Some(parked) => put(parked), None => { let _ = with_entry(|entry| entry.hardware = None); return stage; } }
                        continue;
                    }
                }
            }
            PendingHardware::Ladder { tid, state } => (tid, state),
        };
        let step = state.ladder.next();
        match step {
            LadderStep::Done { eat } => return finish(state, eat),
            LadderStep::Send(proc_call) => { put(PendingHardware::Ladder { tid, state }); enter(proc_call); }
            LadderStep::Activate(root) => {
                let activated = activate(root);
                put(PendingHardware::Ladder { tid, state });
                record(Ok(activated as u64));
            }
        }
    }
}

/// Make one window the foreground window, which is what an accepted
/// `WM_MOUSEACTIVATE` asks for. # C: O(N_windows + N_queued)
fn activate(root: u32) -> bool {
    WindowId::from_raw(root).is_some_and(|window| super::super::activation::activate_for_current(window, true))
}

/// Enter one window procedure and record its answer in the parked ladder.
/// # C: O(N_sends + N_windows) plus the procedure; # Sleeps: yes
fn enter(proc_call: ProcCall) {
    record(send::send_current(proc_call.hwnd as u64, proc_call.message, proc_call.wparam, proc_call.lparam as u64));
}

/// Retire the ladder and say what the retrieval does with the message.
/// # C: O(N_queued)
fn finish(parked: PendingLadder, eat: bool) -> Stage {
    let Some(tid) = current_tid() else { return Stage::Ready; };
    let PendingLadder { id, prepared, dropped, .. } = parked;
    let _ = with_entry(|entry| entry.hardware = None);
    if dropped { return Stage::Again; }
    let stage = with_entry(|entry| {
        if eat { let _ = entry.windows.lock().read_selected_for_thread(tid, id, true); return Stage::Again; }
        prepared_view(entry, tid, id, prepared)
    });
    stage.unwrap_or(Stage::Ready)
}

/// Drop a parked ladder whose thread is gone. # C: O(1)
pub(crate) fn cancel_thread(entry: &mut super::super::GuiEntry, tid: u64) {
    if entry.hardware.as_ref().is_some_and(|parked| parked.tid() == tid) { entry.hardware = None; }
}
