//! Per-thread mouse hover and leave tracking.
//!
//! One record per thread names the window being tracked, the events wanted and
//! the hover dwell. A query answers the record; a cancel clears the named
//! events and drops the record once neither hover nor leave remains.

use alloc::vec::Vec;
use super::{WindowId, WindowManager};

pub const TME_HOVER: u32 = 0x0000_0001;
pub const TME_LEAVE: u32 = 0x0000_0002;
pub const TME_NONCLIENT: u32 = 0x0000_0010;
pub const TME_QUERY: u32 = 0x4000_0000;
pub const TME_CANCEL: u32 = 0x8000_0000;
/// Dwell request meaning "use the system hover time".
pub const HOVER_DEFAULT: u32 = 0xffff_ffff;
/// System hover dwell in milliseconds when no setting overrides it.
pub const DEFAULT_HOVER_TIME: u32 = 400;

/// One thread's tracking record. A record with no window tracks nothing.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct MouseTracking { pub hwnd: Option<WindowId>, pub flags: u32, pub hover_time: u32 }

/// What a tracking request asks the caller to do next.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TrackAction {
    /// Answer the stored record without changing it.
    Query(MouseTracking),
    /// The pointer is outside the tracked window: post the leave message now
    /// (non-client when the request asked for it) and keep the stored record.
    PostLeave { hwnd: WindowId, nonclient: bool },
    /// Track this window, arming the hover timer for `hover_time` ms.
    Track(MouseTracking),
    /// Stop tracking; kill any armed hover timer for `hwnd`.
    Stop { hwnd: Option<WindowId> },
}

/// The window, hit-test code and screen point the thread's last pointer
/// message was prepared for.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct LastMouse { pub hwnd: Option<WindowId>, pub hittest: i32, pub pos: (i32, i32) }

/// One thread's tracking: the request, the hover anchor point and the last
/// pointer message.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct ThreadTracking { record: MouseTracking, anchor: (i32, i32), last: LastMouse }

/// Per-thread tracking records.
#[derive(Default)]
pub struct MouseTracks { entries: Vec<(u64, ThreadTracking)> }

impl MouseTracks {
    /// # C: O(1)
    pub const fn new() -> Self { Self { entries: Vec::new() } }
    /// # C: O(N_threads)
    pub fn get(&self, tid: u64) -> MouseTracking { self.thread(tid).record }
    /// # C: O(N_threads)
    pub fn set(&mut self, tid: u64, record: MouseTracking) { self.update(tid, |thread| thread.record = record); }
    fn thread(&self, tid: u64) -> ThreadTracking {
        self.entries.iter().find(|(owner, _)| *owner == tid).map_or(ThreadTracking::default(), |(_, thread)| *thread)
    }
    fn update(&mut self, tid: u64, f: impl FnOnce(&mut ThreadTracking)) {
        if let Some((_, slot)) = self.entries.iter_mut().find(|(owner, _)| *owner == tid) { f(slot); return; }
        if self.entries.try_reserve(1).is_err() { return; }
        let mut thread = ThreadTracking::default();
        f(&mut thread);
        self.entries.push((tid, thread));
    }
}

/// The MK_* state a hover reports from the asynchronous key state: the
/// buttons (exchanged when the system swaps them), shift and control.
/// # C: O(1)
pub fn mouse_keys(keys: &[u8], swapped: bool) -> u64 {
    const DOWN: u8 = 0x80;
    const VK_LBUTTON: usize = 0x01; const VK_RBUTTON: usize = 0x02; const VK_MBUTTON: usize = 0x04;
    const VK_XBUTTON1: usize = 0x05; const VK_XBUTTON2: usize = 0x06; const VK_SHIFT: usize = 0x10; const VK_CONTROL: usize = 0x11;
    const MK_SHIFT: u64 = 0x0004; const MK_CONTROL: u64 = 0x0008; const MK_XBUTTON1: u64 = 0x0020; const MK_XBUTTON2: u64 = 0x0040;
    let (left, right) = if swapped { (VK_RBUTTON, VK_LBUTTON) } else { (VK_LBUTTON, VK_RBUTTON) };
    [(left, super::MK_LBUTTON as u64), (right, super::MK_RBUTTON as u64), (VK_MBUTTON, super::MK_MBUTTON as u64), (VK_SHIFT, MK_SHIFT),
        (VK_CONTROL, MK_CONTROL), (VK_XBUTTON1, MK_XBUTTON1), (VK_XBUTTON2, MK_XBUTTON2)]
        .into_iter().filter(|(vk, _)| keys.get(*vk).is_some_and(|state| state & DOWN != 0)).fold(0, |mask, (_, mk)| mask | mk)
}

pub const WM_MOUSEHOVER: u32 = 0x02a1;
pub const WM_NCMOUSEHOVER: u32 = 0x02a0;
pub const WM_MOUSELEAVE: u32 = 0x02a3;
pub const WM_NCMOUSELEAVE: u32 = 0x02a2;

/// One hover-timer tick's owner work: the posts in order, and the window
/// whose timer stops when nothing is tracked any more.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct TrackTick { pub posts: Vec<(WindowId, u32, u64, i64)>, pub stop: Option<WindowId> }

/// The tracked request seen from the window now under the pointer: leave
/// once it is elsewhere or on the other side of the client edge, hover once
/// it has rested inside the hover rectangle for the dwell. `under`/`hittest`/
/// `pos` name the pointer; `client` is `pos` in `under`'s client space.
/// # C: O(1)
pub fn tick(mut record: MouseTracking, anchor: &mut (i32, i32), under: Option<WindowId>, hittest: i32, pos: (i32, i32),
    client: (i32, i32), hover: (i32, i32), keys: u64) -> (MouseTracking, TrackTick) {
    let mut out = TrackTick::default();
    let Some(tracked) = record.hwnd else { return (record, out); };
    let nonclient = record.flags & TME_NONCLIENT != 0;
    if record.flags & TME_LEAVE != 0 {
        let leave = if under != Some(tracked) { true } else if hittest == super::HTCLIENT { nonclient } else { !nonclient };
        if leave {
            out.posts.push((tracked, if nonclient { WM_NCMOUSELEAVE } else { WM_MOUSELEAVE }, 0, 0));
            record.flags &= !TME_LEAVE;
        }
    }
    if under != Some(tracked) { record.flags &= !TME_HOVER; }
    if record.flags & TME_HOVER != 0 {
        if (pos.0 - anchor.0).abs() > hover.0 / 2 || (pos.1 - anchor.1).abs() > hover.1 / 2 { *anchor = pos; }
        else {
            if hittest == super::HTCLIENT { out.posts.push((tracked, WM_MOUSEHOVER, keys, super::mouse_lparam(client.0, client.1))); }
            else if nonclient { out.posts.push((tracked, WM_NCMOUSEHOVER, hittest as u64, super::mouse_lparam(pos.0, pos.1))); }
            record.flags &= !TME_HOVER;
        }
    }
    if record.flags & (TME_HOVER | TME_LEAVE) == 0 { out.stop = Some(tracked); record = MouseTracking::default(); }
    (record, out)
}

/// Decide one tracking request. `pointer_inside` reports whether the pointer
/// currently sits over the requested window. # C: O(1)
pub fn track_action(stored: MouseTracking, hwnd: WindowId, flags: u32, hover_time: u32,
    pointer_inside: bool, system_hover: u32) -> TrackAction {
    if flags & TME_QUERY != 0 { return TrackAction::Query(stored); }
    if flags & TME_CANCEL != 0 {
        if stored.hwnd != Some(hwnd) { return TrackAction::Query(stored); }
        let remaining = stored.flags & !(flags & !TME_CANCEL);
        if remaining & (TME_HOVER | TME_LEAVE) == 0 { return TrackAction::Stop { hwnd: stored.hwnd }; }
        return TrackAction::Track(MouseTracking { hwnd: stored.hwnd, flags: remaining, hover_time: stored.hover_time });
    }
    if flags & TME_LEAVE != 0 && !pointer_inside {
        return TrackAction::PostLeave { hwnd, nonclient: flags & TME_NONCLIENT != 0 };
    }
    if !pointer_inside { return TrackAction::Stop { hwnd: stored.hwnd }; }
    let requested = if flags & TME_HOVER != 0 { hover_time } else { HOVER_DEFAULT };
    let dwell = if requested == HOVER_DEFAULT || requested == 0 { system_hover } else { requested };
    TrackAction::Track(MouseTracking { hwnd: Some(hwnd), flags, hover_time: dwell })
}

impl WindowManager {
    /// # C: O(N_threads)
    pub fn mouse_tracking(&self, tid: u64) -> MouseTracking { self.tracks.get(tid) }
    /// # C: O(N_threads)
    pub fn set_mouse_tracking(&mut self, tid: u64, record: MouseTracking) { self.tracks.set(tid, record) }
    /// Record the window, hit test and screen point one pointer message was
    /// prepared for. # C: O(N_threads)
    pub fn note_mouse_window(&mut self, tid: u64, hwnd: WindowId, hittest: i32, pos: (i32, i32)) {
        self.tracks.update(tid, |thread| thread.last = LastMouse { hwnd: Some(hwnd), hittest, pos });
    }

    /// A new tracking request rests its hover from the pointer's point now.
    /// # C: O(N_threads + N_windows)
    pub fn anchor_mouse_tracking(&mut self, tid: u64, scope: WindowId) {
        let (_, _, pos) = self.mouse_window(tid, scope);
        self.tracks.update(tid, |thread| thread.anchor = pos);
    }

    /// The window under the cursor within `scope`, its hit test and the point:
    /// the last pointer message's own when it went to that window, else the
    /// cursor taken as a client hit. # C: O(N_threads + N_windows)
    fn mouse_window(&mut self, tid: u64, scope: WindowId) -> (Option<WindowId>, i32, (i32, i32)) {
        let cursor = self.cursor;
        let under = self.windows_in_scope(scope, cursor.0, cursor.1).first().copied();
        let last = self.tracks.thread(tid).last;
        if under.is_some() && under == last.hwnd { return (under, last.hittest, last.pos); }
        self.tracks.update(tid, |thread| thread.last.hwnd = None);
        let disabled = under.and_then(|id| self.get(id)).is_some_and(|record| record.style & super::styles::WS_DISABLED != 0);
        (under, if under.is_none() { super::HTNOWHERE } else if disabled { super::HTERROR } else { super::HTCLIENT }, cursor)
    }

    /// One tick of the thread's hover timer on `scope`: decide the leave and
    /// hover posts and store what tracking remains. `hover` is the hover
    /// rectangle's width and height, `keys` the MK_* state.
    /// # C: O(N_threads + N_windows)
    pub fn mouse_tracking_tick(&mut self, tid: u64, scope: WindowId, hover: (i32, i32), keys: u64) -> TrackTick {
        let (under, hittest, pos) = self.mouse_window(tid, scope);
        let client = under.and_then(|id| self.client_origin_screen(id))
            .map_or(pos, |(x, y, mirrored)| (if mirrored { x - pos.0 } else { pos.0 - x }, pos.1 - y));
        let thread = self.tracks.thread(tid);
        let mut anchor = thread.anchor;
        let (record, out) = tick(thread.record, &mut anchor, under, hittest, pos, client, hover, keys);
        self.tracks.update(tid, |thread| { thread.record = record; thread.anchor = anchor; });
        out
    }

    /// Whether the screen cursor sits inside one window's rectangle.
    /// # C: O(N_windows)
    pub fn pointer_inside(&self, id: WindowId) -> bool {
        let Some(rect) = self.rect(id) else { return false; };
        let (x, y) = self.cursor;
        x >= rect.left && x < rect.right && y >= rect.top && y < rect.bottom
    }
}

#[cfg(test)]
#[path = "tests/mouse_track.rs"]
mod tests;
