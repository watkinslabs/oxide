use alloc::vec::Vec;
use ipc::win32_window::{WindowPlacement, WindowRect, NO_POINT};
use syscall::nt_compositor::Monitor;
use super::codec::*;

const WS_CHILD: u32 = 0x4000_0000;
const WS_EX_TOOLWINDOW: u32 = 0x0000_0080;
const SW_SHOWMAXIMIZED: u32 = 3;
const SW_SHOWMINIMIZED: u32 = 2;
const WPF_RESTORETOMAXIMIZED: u32 = 2;
const SWP_NOSIZE: u32 = 0x0001;
const SWP_NOZORDER: u32 = 0x0004;
const SWP_NOACTIVATE: u32 = 0x0010;
/// Which parts of a placement a set applies.
pub(super) const PLACE_MIN: u32 = 1;
pub(super) const PLACE_MAX: u32 = 2;
pub(super) const PLACE_RECT: u32 = 4;

/// Adapter boundary; placement state belongs to the window record, every
/// show to the one show owner, every move to the position transaction.
pub(super) trait Owner {
    fn context(&mut self, hwnd: u64) -> Option<Context>;
    /// The placement refreshed from the window's current rectangle.
    fn placement(&mut self, hwnd: u64) -> Option<WindowPlacement>;
    /// Store the parts given; a stored maximized point is forgotten when the
    /// window does not need it.
    fn store(&mut self, hwnd: u64, min: Option<(i32, i32)>, max: Option<(i32, i32)>, normal: Option<WindowRect>) -> bool;
    fn desktop(&mut self) -> Option<Vec<Monitor>>;
    /// SetWindowPos with no z-order change.
    fn set_window_pos(&mut self, hwnd: u64, rect: WindowRect, flags: u32);
    fn show(&mut self, hwnd: u64, command: u32);
    fn iconic(&mut self, hwnd: u64) -> bool;
    fn set_restore_max(&mut self, hwnd: u64);
    fn invalid_parameter(&mut self);
}

/// Bad pointers and truncated copies cannot reach window mutations. # C: O(1) + apply
pub(super) fn read_apply(owner: &mut impl Owner, hwnd: u64, pointer: u64,
    mut read: impl FnMut(&mut [u8], u64) -> bool) -> u64 {
    if pointer == 0 || pointer.checked_add(BYTES as u64).is_none() { return 0; }
    let mut bytes = [0; BYTES];
    if !read(&mut bytes, pointer) { return 0; }
    apply(owner, hwnd, &bytes)
}

/// Caller supplies length=44; no output is written for invalid length or HWND. # C: O(monitors)
pub(super) fn read_query(owner: &mut impl Owner, hwnd: u64, pointer: u64,
    mut read: impl FnMut(&mut [u8], u64) -> bool, mut write: impl FnMut(u64, &[u8]) -> bool) -> u64 {
    if pointer == 0 || pointer.checked_add(BYTES as u64).is_none() { return 0; }
    let mut length = [0; 4];
    if !read(&mut length, pointer) { return 0; }
    if u32::from_le_bytes(length) != BYTES as u32 { owner.invalid_parameter(); return 0; }
    let Some(bytes) = query(owner, hwnd) else { return 0; };
    u64::from(write(pointer, &bytes))
}

fn screen_rect(r: syscall::nt_compositor::Rect) -> Option<WindowRect> {
    r.validate().ok()?;
    Some(WindowRect { left: r.x, top: r.y, right: r.x.checked_add(r.width as i32)?, bottom: r.y.checked_add(r.height as i32)? })
}

/// The monitor a rectangle is on, nearest when it is on none. # C: O(monitors)
fn select_monitor(rect: WindowRect, monitors: &[Monitor]) -> Option<&Monitor> {
    monitors.iter().filter(|m| screen_rect(m.monitor).is_some() && screen_rect(m.workarea).is_some()).max_by_key(|m| {
        let r = m.monitor;
        let (left, top, right, bottom) = (r.x as i64, r.y as i64, r.x as i64+r.width as i64, r.y as i64+r.height as i64);
        let w = (right.min(rect.right as i64)-left.max(rect.left as i64)).max(0);
        let h = (bottom.min(rect.bottom as i64)-top.max(rect.top as i64)).max(0);
        let dx = (left-rect.right as i64).max(rect.left as i64-right).max(0) as i128;
        let dy = (top-rect.bottom as i64).max(rect.top as i64-bottom).max(0) as i128;
        (w*h, -(dx*dx+dy*dy))
    })
}

fn work_of(rect: WindowRect, monitors: &[Monitor]) -> Option<WindowRect> { screen_rect(select_monitor(rect, monitors)?.workarea) }

/// Move a rectangle wholly off its monitor's work area back onto it, size kept. # C: O(monitors)
fn rect_onscreen(mut rect: WindowRect, monitors: &[Monitor]) -> WindowRect {
    let Some(work) = work_of(rect, monitors) else { return rect; };
    if rect.right <= work.left { rect.right = rect.right.saturating_add(work.left.saturating_sub(rect.left)); rect.left = work.left; }
    else if rect.left >= work.right { rect.left = rect.left.saturating_add(work.right.saturating_sub(rect.right)); rect.right = work.right; }
    if rect.bottom <= work.top { rect.bottom = rect.bottom.saturating_add(work.top.saturating_sub(rect.top)); rect.top = work.top; }
    else if rect.top >= work.bottom { rect.top = rect.top.saturating_add(work.bottom.saturating_sub(rect.bottom)); rect.bottom = work.bottom; }
    rect
}

fn point_onscreen(point: (i32, i32), monitors: &[Monitor]) -> (i32, i32) {
    let r = rect_onscreen(WindowRect { left: point.0, top: point.1, right: point.0.saturating_add(1), bottom: point.1.saturating_add(1) }, monitors);
    (r.left, r.top)
}

/// A top-level window that is not a tool window quotes its placement in
/// work-area coordinates of the monitor its normal rectangle is on.
fn work_origin(context: Context, normal: WindowRect, monitors: &[Monitor]) -> Option<(i32, i32)> {
    if context.style & WS_CHILD != 0 || context.ex_style & WS_EX_TOOLWINDOW != 0 { return None; }
    work_of(normal, monitors).map(|w| (w.left, w.top))
}

fn shift(point: (i32, i32), by: (i32, i32), sign: i32) -> (i32, i32) {
    if point == NO_POINT { return point; }
    (point.0.saturating_add(by.0 * sign), point.1.saturating_add(by.1 * sign))
}

fn shift_rect(r: WindowRect, by: (i32, i32), sign: i32) -> WindowRect {
    let (dx, dy) = (by.0 * sign, by.1 * sign);
    WindowRect { left: r.left.saturating_add(dx), top: r.top.saturating_add(dy), right: r.right.saturating_add(dx), bottom: r.bottom.saturating_add(dy) }
}

/// The placement in screen coordinates: the refreshed record and the show
/// command its style names. # C: O(1) + owner calls
pub(super) fn window_placement(owner: &mut impl Owner, hwnd: u64) -> Option<Placement> {
    let context = owner.context(hwnd)?;
    let p = owner.placement(hwnd)?;
    let show = if context.style & WS_MINIMIZE != 0 { SW_SHOWMINIMIZED } else if context.style & WS_MAXIMIZE != 0 { SW_SHOWMAXIMIZED } else { SW_SHOWNORMAL };
    Some(Placement { flags: if p.restore_max { WPF_RESTORETOMAXIMIZED } else { 0 }, show, min: p.min_pos, max: p.max_pos, normal: p.normal })
}

/// GetWindowPlacement: screen coordinates moved into work-area ones; a
/// maximized window's maximized point stays in screen coordinates.
/// # C: O(monitors)
pub(super) fn query(owner: &mut impl Owner, hwnd: u64) -> Option<[u8; BYTES]> {
    let context = owner.context(hwnd)?;
    let mut p = window_placement(owner, hwnd)?;
    let monitors = owner.desktop().unwrap_or_default();
    if let Some(origin) = work_origin(context, p.normal, &monitors) {
        p.min = shift(p.min, origin, -1);
        if context.style & WS_MAXIMIZE == 0 { p.max = shift(p.max, origin, -1); }
        p.normal = shift_rect(p.normal, origin, -1);
    }
    Some(p.encode())
}

/// SetWindowPlacement: work-area coordinates moved into screen ones, then
/// the placement applied. # C: O(monitors) + owner calls
pub(super) fn apply(owner: &mut impl Owner, hwnd: u64, bytes: &[u8]) -> u64 {
    let Some(mut placement) = Placement::decode(bytes) else { owner.invalid_parameter(); return 0; };
    let Some(context) = owner.context(hwnd) else { return 0; };
    let mut flags = PLACE_MAX | PLACE_RECT;
    if placement.flags & WPF_SETMINPOSITION != 0 { flags |= PLACE_MIN; }
    let monitors = owner.desktop().unwrap_or_default();
    if let Some(origin) = work_origin(context, placement.normal, &monitors) {
        placement.min = shift(placement.min, origin, 1);
        placement.max = shift(placement.max, origin, 1);
        placement.normal = shift_rect(placement.normal, origin, 1);
    }
    u64::from(set_window_placement(owner, hwnd, placement, flags))
}

/// Store the parts `flags` names, kept on screen, move the window to the one
/// its state uses, then show it with the placement's command.
/// # C: O(monitors) + owner calls
pub(super) fn set_window_placement(owner: &mut impl Owner, hwnd: u64, mut wp: Placement, flags: u32) -> bool {
    let monitors = owner.desktop().unwrap_or_default();
    if flags & PLACE_MIN != 0 { wp.min = point_onscreen(wp.min, &monitors); }
    if flags & PLACE_MAX != 0 { wp.max = point_onscreen(wp.max, &monitors); }
    if flags & PLACE_RECT != 0 { wp.normal = rect_onscreen(wp.normal, &monitors); }
    let Some(context) = owner.context(hwnd) else { return false; };
    if !owner.store(hwnd, (flags & PLACE_MIN != 0).then_some(wp.min), (flags & PLACE_MAX != 0).then_some(wp.max),
        (flags & PLACE_RECT != 0).then_some(wp.normal)) { return false; }
    let at = |p: (i32, i32)| WindowRect { left: p.0, top: p.1, right: p.0, bottom: p.1 };
    if context.style & WS_MINIMIZE != 0 {
        if flags & PLACE_MIN != 0 { owner.set_window_pos(hwnd, at(wp.min), SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE); }
    } else if context.style & WS_MAXIMIZE != 0 {
        if flags & PLACE_MAX != 0 { owner.set_window_pos(hwnd, at(wp.max), SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE); }
    } else if flags & PLACE_RECT != 0 { owner.set_window_pos(hwnd, wp.normal, SWP_NOZORDER | SWP_NOACTIVATE); }
    owner.show(hwnd, wp.show);
    if owner.iconic(hwnd) && wp.flags & WPF_RESTORETOMAXIMIZED != 0 { owner.set_restore_max(hwnd); }
    true
}

/// SetInternalWindowPos: a placement with the show command and only the
/// normal rectangle and minimized point given. # C: as `set_window_placement`
pub(super) fn set_internal(owner: &mut impl Owner, hwnd: u64, show: u32, rect: Option<WindowRect>, point: Option<(i32, i32)>) {
    let mut wp = Placement { flags: 0, show, min: NO_POINT, max: NO_POINT, normal: WindowRect { left: 0, top: 0, right: 0, bottom: 0 } };
    let mut flags = 0;
    if let Some(point) = point { flags |= PLACE_MIN; wp.flags |= WPF_SETMINPOSITION; wp.min = point; }
    if let Some(rect) = rect { flags |= PLACE_RECT; wp.normal = rect; }
    let _ = set_window_placement(owner, hwnd, wp, flags);
}
