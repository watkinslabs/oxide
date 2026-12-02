//! Modal scrollbar tracking and the owner work each tracker event asks for.
//! The loop follows the drag-detect loop: canonical queue retrieval, the
//! process message wait, and the capture the tracked window holds. Decisions
//! live in `ipc::win32_window::scroll_track`; this file only performs them.
use ipc::win32_window::{MessageFilter, WinMessage, WindowId, ScrollState, SB_CTL, WM_LBUTTONUP, WM_QUIT, queue_status};
use ipc::win32_window::hardware::is_mouse_message;
use ipc::win32_window::scroll_track::{self as track, ScrollEffect, ScrollEvent, ScrollHit, SCROLL_TIMER};
use ipc::win32_gdi::ScrollPart;
use crate::nt_window::{activation, caret, message_queue, owner, send, user_input, winproc};
use crate::nt_wine_window::queue_raw::wait;
use super::control_draw::Tracked;
use super::proc_abi::{DPI, SM_CXVSCROLL, SM_CYHSCROLL};

/// Every message of every window of the calling thread.
const ANY_MESSAGE: MessageFilter = MessageFilter { hwnd: None, first: 0, last: 0 };

fn metrics() -> (i32, i32) {
    let metric = |index| ipc::win32_gdi::system_metric_default(index).unwrap_or(0);
    (metric(SM_CXVSCROLL), metric(SM_CYHSCROLL))
}

fn split(lparam: u64) -> (i32, i32) { (lparam as u16 as i16 as i32, (lparam >> 16) as u16 as i16 as i32) }

fn window_of(hwnd: u64) -> Option<WindowId> { u32::try_from(hwnd).ok().and_then(WindowId::from_raw) }

/// WM_SYSCOMMAND SC_HSCROLL/SC_VSCROLL: track a standard bar from the screen
/// point in lParam. # C: O(N_messages * N_windows); # Sleeps: yes
pub(crate) fn track_nonclient(hwnd: u64, bar: i32, lparam: u64) {
    let Some(window) = window_of(hwnd) else { return; };
    let Some(Some(pt)) = owner::with_state(|state| state.scroll_point_from_screen(window, bar, split(lparam))) else { return; };
    track(hwnd, window, bar, pt);
}

/// WM_LBUTTONDOWN on a scrollbar control: track it from the client point.
/// # C: O(N_messages * N_windows); # Sleeps: yes
pub(crate) fn track_control(hwnd: u64, lparam: u64) {
    let Some(window) = window_of(hwnd) else { return; };
    track(hwnd, window, SB_CTL, split(lparam));
}

/// WM_NCMOUSEMOVE over a standard bar (screen point in lParam) or
/// WM_NCMOUSELEAVE. # C: O(N_windows) plus the owners; # Sleeps: yes
pub(crate) fn nonclient_hover(hwnd: u64, bar: i32, leave: bool, lparam: u64) {
    let Some(window) = window_of(hwnd) else { return; };
    if leave { event(hwnd, window, bar, ScrollEvent::NcMouseLeave, (0, 0)); return; }
    let Some(Some(pt)) = owner::with_state(|state| state.scroll_point_from_screen(window, bar, split(lparam))) else { return; };
    event(hwnd, window, bar, ScrollEvent::NcMouseMove, pt);
}

/// A tracking message reaching the control procedure outside the loop.
/// # C: O(N_windows) plus the owners; # Sleeps: yes
pub(crate) fn control_event(hwnd: u64, message: u32, lparam: u64) {
    let (Some(window), Some(kind)) = (window_of(hwnd), ScrollEvent::from_message(message)) else { return; };
    event(hwnd, window, SB_CTL, kind, split(lparam));
}

/// The reference's tracking loop: tracking messages go to the tracker, the
/// rest are dispatched, until the button comes up or capture moves away.
fn track(hwnd: u64, window: WindowId, bar: i32, pt: (i32, i32)) {
    event(hwnd, window, bar, ScrollEvent::ButtonDown, pt);
    loop {
        let Some(message) = next_message() else { break; };
        let kind = ScrollEvent::from_message(message.message).filter(|kind| match kind {
            ScrollEvent::ButtonDown => false,
            ScrollEvent::Timer => message.wparam == SCROLL_TIMER,
            _ => true,
        });
        // Retrieved pointer messages carry the screen point; the capture
        // makes them the tracked window's client messages.
        let pointer = is_mouse_message(message.message);
        let point = |kind| if pointer { owner::with_state(|state| state.scroll_point_from_screen(window, kind, split(message.lparam as u64))).flatten() }
            else { Some(split(message.lparam as u64)) };
        match kind {
            Some(kind) => if let Some(pt) = point(bar) { event(hwnd, window, bar, kind, pt); },
            None if pointer => if let Some((x, y)) = point(SB_CTL) {
                let lparam = (x as u16 as u64) | ((y as u16 as u64) << 16);
                let _ = winproc::dispatch_message(hwnd, message.message, message.wparam, lparam);
            },
            None => if let Some(target) = message.hwnd { let _ = winproc::dispatch_message(target.raw() as u64, message.message, message.wparam, message.lparam as u64); },
        }
        let (alive, captured) = owner::with_state(|state| (state.get(window).is_some(), state.capture_window() == Some(window))).unwrap_or((false, false));
        if !alive { user_input::release_capture_for_current(); break; }
        if message.message == WM_LBUTTONUP || !captured { break; }
    }
}

/// Service sends, then take the next queued message, parking until one
/// arrives. A quit or an interrupted park ends tracking. # Sleeps: yes
fn next_message() -> Option<WinMessage> {
    loop {
        while send::pump_current() {}
        let tid = owner::current_tid()?;
        let found = owner::with_state_mut(|state| {
            state.expire_timers(timekeeper::monotonic_ns());
            state.peek_for_thread(tid, ANY_MESSAGE, true)
        })?;
        if let Some(message) = found { return (message.message != WM_QUIT).then_some(message); }
        crate::nt_gdi::flush_pending_for_current(true);
        // A kernel loop may not ignore a pending signal the way the
        // reference's user-mode loop does.
        if message_queue::msg_wait(0, 0, wait::INFINITE, queue_status::QS_ALLINPUT) == wait::WAIT_IO_COMPLETION { return None; }
    }
}

/// Run one event through the process tracker, then perform its effects in order.
fn event(hwnd: u64, window: WindowId, bar: i32, kind: ScrollEvent, pt: (i32, i32)) {
    let (cx, cy) = metrics();
    let Some(Ok(effects)) = owner::with_state_mut(|state| state.scroll_track_event(window, bar, kind, pt, cx, cy, DPI)) else { return; };
    for effect in effects { apply(hwnd, window, bar, effect); }
}

fn apply(hwnd: u64, window: WindowId, bar: i32, effect: ScrollEffect) {
    let mut sink = caret::publish::Current;
    match effect {
        ScrollEffect::HideCaret => { let _ = caret::live::hide_caret_for_current(hwnd, &mut sink); }
        ScrollEffect::ShowCaret => { let _ = caret::live::show_caret_for_current(hwnd, &mut sink); }
        ScrollEffect::SetCapture => { let _ = user_input::set_capture_for_current(hwnd, 0); }
        ScrollEffect::ReleaseCapture => { let _ = user_input::release_capture_for_current(); }
        ScrollEffect::SetFocus => { let _ = activation::set_focus_for_current(hwnd); }
        ScrollEffect::TrackLeave { nonclient } => {
            if !user_input::mouse_tracking_for_current().is_some_and(|record| !track::leave_needs_arm(record, window, nonclient)) {
                let flags = ipc::win32_window::TME_LEAVE | if nonclient { ipc::win32_window::TME_NONCLIENT } else { 0 };
                let _ = crate::nt_wine_window::track_mouse_event_for(flags, hwnd, 0, |_| 0);
            }
        }
        ScrollEffect::Notify { message, wparam } => {
            let (target, control) = if bar == SB_CTL {
                (owner::with_state(|state| state.relative_parent(window)).flatten().map_or(0, |parent| parent.raw() as u64), hwnd)
            } else { (hwnd, 0) };
            if target != 0 { let _ = send::send_for_current(target, message, wparam, control); }
        }
        ScrollEffect::SetTimer { delay } => { let _ = user_input::set_system_timer_for_current(hwnd, SCROLL_TIMER, delay); }
        ScrollEffect::KillTimer => { let _ = user_input::kill_system_timer_for_current(hwnd, SCROLL_TIMER); }
        ScrollEffect::Draw { hit, arrows, interior, info, moving } => draw(hwnd, window, bar, hit, arrows, interior, info, moving),
    }
}

/// SB_CTL draws through the control's drawing callback with the tracking
/// record; a standard bar repaints its nonclient raster with the pressed part.
#[allow(clippy::too_many_arguments)]
fn draw(hwnd: u64, window: WindowId, bar: i32, hit: ScrollHit, arrows: bool, interior: bool, info: track::TrackingInfo, moving: bool) {
    if bar == SB_CTL { let _ = super::control_refresh::tracked(hwnd, arrows, interior, Some(Tracked { hit, info, moving }), 0); return; }
    let Some((state, vertical, captured)) = owner::with_state(|manager| {
        let state = manager.owned_scroll_state(window, bar).ok()?;
        Some((state, bar == ipc::win32_window::SB_VERT, manager.capture_window() == Some(window)))
    }).flatten() else { return; };
    let pressed = match track::pressed_part(hit, info, vertical, captured) {
        ScrollHit::Nowhere => ScrollPart::None, ScrollHit::TopArrow => ScrollPart::FirstArrow, ScrollHit::TopRect => ScrollPart::FirstPage,
        ScrollHit::Thumb => ScrollPart::Thumb, ScrollHit::BottomRect => ScrollPart::LastPage, ScrollHit::BottomArrow => ScrollPart::LastArrow,
    };
    // The raster places the thumb from a value, so a dragged thumb is drawn at
    // the value its pixel offset maps to.
    let state = if moving && info.win == Some(window) && info.bar == bar { ScrollState { tracking: true, track_pos: info.thumb_val, ..state } } else { state };
    let _ = crate::nt_gdi::repaint_nonclient_scroll_part_for_current(hwnd, bar, state, interior, pressed);
}
