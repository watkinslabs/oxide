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

/// One tracking request's owner work, in order: the leave posts, the hover
/// timer to kill, then the timer to arm with its dwell.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct TrackRequest { pub posts: Vec<(WindowId, u32)>, pub kill: Option<WindowId>, pub arm: Option<(WindowId, u32)> }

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
        if let Some(message) = pending_leave(record, under, hittest) {
            out.posts.push((tracked, message, 0, 0));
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

/// The leave a leave-tracking record owes with the pointer over `under` at
/// `hittest`: another window, or the other side of the client edge than the
/// request names. # C: O(1)
fn pending_leave(record: MouseTracking, under: Option<WindowId>, hittest: i32) -> Option<u32> {
    let nonclient = record.flags & TME_NONCLIENT != 0;
    let leave = if under != record.hwnd { true } else if hittest == super::HTCLIENT { nonclient } else { !nonclient };
    leave.then_some(if nonclient { WM_NCMOUSELEAVE } else { WM_MOUSELEAVE })
}

/// Decide one tracking request (not a query) for `hwnd` against the stored
/// record, with `under`/`hittest` the window under the pointer within `hwnd`
/// and its hit test. A cancel clears the named events of a matching record
/// only. A leave request while the pointer is outside `hwnd` posts the leave
/// at once and keeps the record. Any other request first posts the leave the
/// previous record still owes, drops it and its timer, and tracks `hwnd`
/// only when the pointer is over `hwnd` itself. # C: O(1)
pub fn request(stored: MouseTracking, hwnd: WindowId, flags: u32, hover_time: u32, system_hover: u32,
    under: Option<WindowId>, hittest: i32) -> (MouseTracking, TrackRequest) {
    let mut out = TrackRequest::default();
    if flags & TME_CANCEL != 0 {
        if stored.hwnd != Some(hwnd) { return (stored, out); }
        let record = MouseTracking { flags: stored.flags & !(flags & !TME_CANCEL), ..stored };
        if record.flags & (TME_HOVER | TME_LEAVE) != 0 { return (record, out); }
        out.kill = stored.hwnd;
        return (MouseTracking::default(), out);
    }
    if flags & TME_LEAVE != 0 && under.is_none() {
        out.posts.push((hwnd, if flags & TME_NONCLIENT != 0 { WM_NCMOUSELEAVE } else { WM_MOUSELEAVE }));
        return (stored, out);
    }
    if let (Some(previous), true) = (stored.hwnd, stored.flags & TME_LEAVE != 0) {
        if let Some(message) = pending_leave(stored, under, hittest) { out.posts.push((previous, message)); }
    }
    out.kill = stored.hwnd;
    if under != Some(hwnd) { return (MouseTracking::default(), out); }
    let requested = if flags & TME_HOVER != 0 { hover_time } else { HOVER_DEFAULT };
    let dwell = if requested == HOVER_DEFAULT || requested == 0 { system_hover } else { requested };
    out.arm = Some((hwnd, dwell));
    (MouseTracking { hwnd: Some(hwnd), flags, hover_time: dwell }, out)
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

    /// One TrackMouseEvent request (not a query) of thread `tid` for `hwnd`,
    /// decided against the window under the pointer within `hwnd` as the
    /// hover timer decides it; an armed request rests its hover from that
    /// point. # C: O(N_threads + N_windows)
    pub fn track_mouse_request(&mut self, tid: u64, hwnd: WindowId, flags: u32, hover_time: u32, system_hover: u32) -> TrackRequest {
        let (under, hittest, pos) = self.mouse_window(tid, hwnd);
        let (record, out) = request(self.tracks.thread(tid).record, hwnd, flags, hover_time, system_hover, under, hittest);
        let armed = out.arm.is_some();
        self.tracks.update(tid, |thread| { thread.record = record; if armed { thread.anchor = pos; } });
        out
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
}

#[cfg(test)]
#[path = "tests/mouse_track.rs"]
mod tests;
