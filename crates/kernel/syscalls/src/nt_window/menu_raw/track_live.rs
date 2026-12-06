//! The modal menu-tracking loop, driven one step at a time.
//!
//! Sends and dispatches enter their window procedure synchronously. The loop's
//! position stays in the process record across each call, so the step that
//! asked for an `LRESULT` reads it from there when the call returns. Messages
//! come through the shared modal retrieval (`message_queue::modal_live`):
//! peeked and left queued, offered to the `MSGF_MENU` message filter, and
//! removed only once the loop has decided they are its own.
use super::entry::{current_tid, with_entry};
use super::popup_window::{self, layout_of, window_rect};
use super::session::{MenuSession, PendingTrack};
use super::track_effects;
use crate::nt_window::message_queue::modal_live;
use crate::nt_window::send;
use crate::nt_wine_window::msg_filter::MSGF_MENU;
use alloc::vec::Vec;
use ipc::win32_menu::chain::{self, BarChain, OpenMenu};
use ipc::win32_menu::popup::{PopupHit, TPM_POPUPMENU};
use ipc::win32_menu::track::PointerEvent;
use ipc::win32_menu::track_loop::{classify, LoopAction, LoopStep, ProcCall, RetrievedMessage, TrackLoop};
use ipc::win32_menu::{MenuId, MenuRect};
use ipc::win32_window::{MessageFilter, WinMessage, WindowId};

/// Every message of every window of the calling thread.
const ANY_MESSAGE: MessageFilter = MessageFilter { hwnd: None, first: 0, last: 0 };
/// Capture claimed for menu tracking rather than an application drag.
const CAPTURE_MENU: u32 = ipc::win32_window::CAPTURE_MENU;
/// The cell metrics one menu bar is measured, drawn and hit-tested with.
fn bar_metrics() -> ipc::win32_gdi::MenuMetrics { ipc::win32_gdi::menu_bar_metrics() }

/// Take the calling thread's parked loop out of the process record; exactly
/// one driver owns it at a time. # C: O(N_process_gui_states)
fn take() -> Option<alloc::boxed::Box<PendingTrack>> {
    let tid = current_tid()?;
    let track = with_entry(|entry| entry.menu_track.take()).flatten()?;
    if track.tid == tid { return Some(track); }
    let _ = with_entry(|entry| entry.menu_track = Some(track));
    None
}

/// The top popup window of the menu this process is tracking, if any.
/// # C: O(N_process_gui_states)
pub(crate) fn top_popup_window() -> Option<u64> {
    with_entry(|entry| entry.menu_track.as_ref().and_then(|track| track.session.top_popup())).flatten()
}

/// # C: O(N_process_gui_states)
fn put(track: alloc::boxed::Box<PendingTrack>) { let _ = with_entry(|entry| entry.menu_track = Some(track)); }

/// # C: O(N_process_gui_states)
fn record(result: Result<u64, ()>) {
    let Some(mut track) = take() else { return; };
    track.state.call_result(result);
    put(track);
}

/// Claim or release the capture the tracked menu holds. # C: O(N_windows)
#[inline(never)]
fn set_capture(hwnd: Option<u64>) {
    let Some(tid) = current_tid() else { return; };
    let window = hwnd.and_then(|hwnd| u32::try_from(hwnd).ok()).and_then(WindowId::from_raw);
    with_entry(|entry| { let _ = entry.windows.lock().set_capture_window(tid, window, CAPTURE_MENU); });
}

/// Whether the session was told to stop. # C: O(N_process_gui_states)
fn cancelled() -> bool { with_entry(|entry| entry.menu_tracking.as_ref().is_some_and(|tracking| tracking.exit)).unwrap_or(true) }

/// The chain the tracked menus form right now: every open popup with its
/// window rectangle and layout, innermost first, and the top menu as a bar on
/// its owner's window when it is not a popup. # C: O(N_open * N_items)
#[inline(never)]
fn chain_of(session: &MenuSession, top: u32) -> (Vec<OpenMenu>, Option<BarChain>) {
    let mut open = Vec::new();
    for (menu, hwnd) in session.innermost_first() {
        let (Some(rect), Some(layout)) = (window_rect(hwnd), layout_of(menu)) else { continue; };
        open.push(OpenMenu { menu, rect, layout });
    }
    (open, bar_chain(session.owner, top))
}

/// The top menu resolved as a menu bar: it opens no window of its own, so it
/// is tested against its owner's window rectangle and the item rectangles the
/// bar is drawn with, in the metrics the bar was measured with. A popup top
/// menu owns no bar and is refused by the chain resolution itself.
/// # C: O(N_windows)
#[inline(never)]
fn bar_chain(owner: u64, top: u32) -> Option<BarChain> {
    MenuId::from_raw(top)?;
    let window = u32::try_from(owner).ok().and_then(WindowId::from_raw)?;
    let rect = with_entry(|entry| entry.windows.lock().rect(window)).flatten()?;
    Some(BarChain { menu: top, bounds: MenuRect { left: rect.left, top: rect.top, right: rect.right, bottom: rect.bottom },
        metrics: bar_metrics() })
}

/// Which menu of the tracked chain a screen point falls on, and where in it.
/// The innermost popup wins, as the reference walks the chain from the open
/// submenu outwards; only once no open popup claims the point does the top
/// menu get its turn, as a bar drawn on the owner's own window.
/// # C: O(N_open * N_items)
#[inline(never)]
fn menu_from_point(session: &MenuSession, top: u32, point: (i32, i32)) -> (Option<u32>, PopupHit) {
    let (open, bar) = chain_of(session, top);
    with_entry(|entry| chain::menu_from_point(&entry.menus, &open, bar.as_ref(), point)).unwrap_or((None, PopupHit::Nowhere))
}

/// One pointer event resolved against the open chain. # C: O(N_open * N_items)
#[inline(never)]
fn pointer_event(session: &MenuSession, top: u32, point: (i32, i32), right: bool) -> PointerEvent {
    let (menu, hit) = menu_from_point(session, top, point);
    let menu_is_bar = menu.and_then(MenuId::from_raw).and_then(|id| with_entry(|entry| entry.menus.is_popup(id).unwrap_or(true))).is_some_and(|popup| !popup);
    PointerEvent { pt: point, menu, hit, menu_is_bar, right_button: right }
}

/// The chain resolution one retrieved message needs, absent for a message that
/// names no point. # C: O(N_open * N_items)
#[inline(never)]
fn resolve_pointer(session: &MenuSession, top: u32, msg: RetrievedMessage) -> Option<PointerEvent> {
    match classify(msg.message, msg.wparam, msg.lparam) {
        LoopAction::ButtonDown { point, right } | LoopAction::ButtonUp { point, right } => Some(pointer_event(session, top, point, right)),
        LoopAction::Move { point } => Some(pointer_event(session, top, point, false)),
        _ => None,
    }
}

/// Where `TrackPopupMenuEx` opens a popup, and the loop that follows it.
/// # C: O(N_messages * N_items); # Sleeps: yes
pub(crate) fn track_popup_menu(owner: u64, menu: u32, flags: u32, x: i32, y: i32) -> u64 {
    let Some(tid) = current_tid() else { return 0; };
    let flags = flags | TPM_POPUPMENU;
    let mut state = TrackLoop::new(flags, owner as u32, menu, (x, y));
    state.begin();
    put(alloc::boxed::Box::new(PendingTrack { tid, state, session: MenuSession::new(owner), origin: (x, y) }));
    drive()
}

/// Track a window's menu bar or system menu from its owner: the bar is drawn in
/// place, so no popup opens for the top menu and the owner holds the capture.
/// # C: O(N_messages * N_items); # Sleeps: yes
pub(crate) fn track_bar_menu(owner: u64, menu: u32, flags: u32, point: (i32, i32)) -> u64 {
    let Some(tid) = current_tid() else { return 0; };
    let mut state = TrackLoop::new(flags & !TPM_POPUPMENU, owner as u32, menu, point);
    state.begin();
    put(alloc::boxed::Box::new(PendingTrack { tid, state, session: MenuSession::new(owner), origin: point }));
    drive()
}

/// Perform steps until the loop reports its command.
/// # C: O(N_messages * N_items) plus the procedures; # Sleeps: yes
fn drive() -> u64 {
    loop {
        let Some(mut track) = take() else { return 0; };
        let Some(step) = with_entry(|entry| track.state.next(&mut entry.menus)) else { return 0; };
        match step {
            LoopStep::Done(executed) => return finish(executed),
            LoopStep::Send(call) => { put(track); call_window_proc(call); }
            LoopStep::Dispatch(call) => { put(track); modal_live::dispatch_message(win_message(call)); }
            LoopStep::Translate(call) => { put(track); modal_live::translate(win_message(call)); }
            LoopStep::Effect(effect) => { track_effects::apply(&mut track, effect); put(track); }
            LoopStep::ShowTop => { show_top(&mut track); put(track); }
            LoopStep::ShowSub { menu, position, submenu, select_first } => { track_effects::show_sub(&mut track, menu, position, submenu, select_first); put(track); }
            LoopStep::Close { menu } => { close_and_follow(&mut track, menu); put(track); }
            LoopStep::PressAt { point } => { initial_press(&mut track, point); put(track); }
            LoopStep::NextMessage => { put(track); if !next_message() { cancel(); } }
        }
    }
}

/// Enter one window procedure and record its `LRESULT` for the step.
/// # C: O(sends + windows) plus the procedure; # Sleeps: yes
#[inline(never)]
fn call_window_proc(call: ProcCall) {
    record(send::send_current(call.hwnd, call.message, call.wparam, call.lparam as u64));
}

/// The queue message one dispatch or translate step names. # C: O(1)
fn win_message(call: ProcCall) -> WinMessage {
    WinMessage { hwnd: u32::try_from(call.hwnd).ok().and_then(WindowId::from_raw), message: call.message, wparam: call.wparam, lparam: call.lparam }
}

/// End tracking: the queue can no longer answer. # C: O(N_process_gui_states)
fn cancel() {
    let Some(mut track) = take() else { return; };
    track.state.cancel();
    put(track);
}

/// Release the capture and report the chosen command. # C: O(N_windows)
#[inline(never)]
fn finish(executed: i32) -> u64 {
    set_capture(None);
    let _ = with_entry(|entry| { entry.menu_tracking = None; entry.menu_track = None; });
    crate::nt_rtl::set_last_win32_error(0);
    if executed < 0 { 0 } else { executed as u64 }
}

/// Measure, place and show the top menu, and claim the capture tracking holds.
/// A popup carrying no item is never tracked. # C: O(N_items + N_windows)
#[inline(never)]
fn show_top(track: &mut PendingTrack) {
    let flags = track.state.flags();
    let menu = track.state.top();
    let (x, y) = track.origin;
    if flags & TPM_POPUPMENU == 0 {
        // A bar is painted in its owner's nonclient band; nothing opens until
        // an item is selected, and the owner holds the capture meanwhile.
        track.state.set_current(menu, 0);
        set_capture(Some(track.session.owner));
        return;
    }
    if popup_window::show_popup(&mut track.session, menu, flags, x, y, 0, 0).is_none() { track.state.abandon(); return; }
    let window = track.session.window_of(menu).unwrap_or(0);
    let _ = with_entry(|entry| if let Some(tracking) = entry.menu_tracking.as_mut() { tracking.top_popup = window; });
    track.state.set_current(menu, window);
    set_capture(Some(if flags & TPM_POPUPMENU != 0 { window } else { track.session.owner }));
    let empty = MenuId::from_raw(menu).and_then(|id| with_entry(|entry| entry.menus.count(id).unwrap_or(0))).unwrap_or(0) == 0;
    if empty && flags & TPM_POPUPMENU != 0 { track.state.abandon(); }
}

/// Retire one popup window and keep the window the loop is following in step
/// with the menu it now tracks. # C: O(N_open)
#[inline(never)]
fn close_and_follow(track: &mut PendingTrack, menu: u32) {
    popup_window::close_popup(&mut track.session, menu);
    let current = track.state.current();
    let window = track.session.window_of(current).unwrap_or(0);
    track.state.set_current(current, window);
}

/// Apply the press that entered tracking, resolved against the bar the press
/// landed on. # C: O(N_items^2)
#[inline(never)]
fn initial_press(track: &mut PendingTrack, point: (i32, i32)) {
    let event = pointer_event(&track.session, track.state.top(), point, false);
    let _ = with_entry(|entry| track.state.press(&mut entry.menus, &event));
}

/// Act on the next message, as the reference loop peeks without removing,
/// offers the message to the `MSGF_MENU` filter, and removes it only once the
/// loop has consumed it; a message that ends tracking without being consumed
/// stays for the application. The loop is parked in the process record while
/// the retrieval runs, since the ladder, the hooks and sent work enter window
/// procedures. Reports whether tracking can continue.
/// # C: O(N_queued * N_windows) plus the ladder and hooks; # Sleeps: yes
#[inline(never)]
fn next_message() -> bool {
    if cancelled() { return false; }
    let peeked = modal_live::peek_message(ANY_MESSAGE, MSGF_MENU);
    let Some(mut track) = take() else { return false; };
    let message = match peeked {
        Ok(message) => message,
        Err(empty) => {
            // The owner hears WM_ENTERIDLE once before the loop first waits.
            let wait = track.state.idle();
            put(track);
            return !wait || empty.wait(ANY_MESSAGE);
        }
    };
    let retrieved = RetrievedMessage { hwnd: message.hwnd.map_or(0, |window| window.raw() as u64),
        message: message.message, wparam: message.wparam, lparam: message.lparam };
    let event = resolve_pointer(&track.session, track.state.top(), retrieved);
    let remove = with_entry(|entry| track.state.message(&mut entry.menus, retrieved, event)).unwrap_or(true);
    put(track);
    if remove { modal_live::remove_message(message); }
    true
}
