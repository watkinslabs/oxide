//! ShowWindow and the minimize/maximize/restore transition it runs, straight
//! line against one host that owns the window record, the sends and the
//! position transaction. Every show (ShowWindow, ShowWindowAsync, placement,
//! creation, the default procedure) runs `show_window`.
use ipc::win32_window::{WindowPlacement, WindowRect};
use super::minmax::{maximized_window, MinMaxInfo};

pub(crate) const SW_HIDE: u32 = 0;
pub(crate) const SW_SHOWNORMAL: u32 = 1;
pub(crate) const SW_SHOWMINIMIZED: u32 = 2;
pub(crate) const SW_SHOWMAXIMIZED: u32 = 3;
pub(crate) const SW_MAXIMIZE: u32 = 3;
pub(crate) const SW_SHOWNOACTIVATE: u32 = 4;
pub(crate) const SW_SHOW: u32 = 5;
pub(crate) const SW_MINIMIZE: u32 = 6;
pub(crate) const SW_SHOWMINNOACTIVE: u32 = 7;
pub(crate) const SW_SHOWNA: u32 = 8;
pub(crate) const SW_RESTORE: u32 = 9;
pub(crate) const SW_SHOWDEFAULT: u32 = 10;
pub(crate) const SW_FORCEMINIMIZE: u32 = 11;
pub(crate) const SWP_NOSIZE: u32 = 0x0001;
pub(crate) const SWP_NOMOVE: u32 = 0x0002;
pub(crate) const SWP_NOZORDER: u32 = 0x0004;
pub(crate) const SWP_NOACTIVATE: u32 = 0x0010;
pub(crate) const SWP_FRAMECHANGED: u32 = 0x0020;
pub(crate) const SWP_SHOWWINDOW: u32 = 0x0040;
pub(crate) const SWP_HIDEWINDOW: u32 = 0x0080;
pub(crate) const SWP_NOCOPYBITS: u32 = 0x0100;
pub(crate) const SWP_NOCLIENTMOVE: u32 = 0x1000;
pub(crate) const SWP_STATECHANGED: u32 = 0x8000;
pub(crate) const WS_POPUP: u32 = 0x8000_0000;
pub(crate) const WS_CHILD: u32 = 0x4000_0000;
pub(crate) const WS_MINIMIZE: u32 = 0x2000_0000;
pub(crate) const WS_VISIBLE: u32 = 0x1000_0000;
pub(crate) const WS_MAXIMIZE: u32 = 0x0100_0000;
pub(crate) const WS_CAPTION: u32 = 0x00c0_0000;
pub(crate) const WM_ACTIVATE: u32 = 0x0006;
pub(crate) const WM_QUERYOPEN: u32 = 0x0013;
pub(crate) const WM_SHOWWINDOW: u32 = 0x0018;
pub(crate) const WA_ACTIVE: u64 = 1;
pub(crate) const EVENT_SYSTEM_MINIMIZESTART: u32 = 0x0016;
pub(crate) const EVENT_SYSTEM_MINIMIZEEND: u32 = 0x0017;
/// Where the default display places a minimized top-level window: off screen.
pub(crate) const ICONIC_PARK: i32 = -32000;

/// The window state, sends and transactions a show needs. Every call takes
/// the canonical lock itself; none is held across a send.
pub(crate) trait ShowHost {
    /// The window's style; `None` once it is gone.
    fn style(&mut self, hwnd: u64) -> Option<u32>;
    fn has_owner(&mut self, hwnd: u64) -> bool;
    /// The startup show command while STARTF_USESHOWWINDOW is still set,
    /// clearing it: the first qualifying show consumes it.
    fn take_startup_show(&mut self) -> Option<u32>;
    /// Answers the previous style.
    fn set_style_bits(&mut self, hwnd: u64, set: u32, clear: u32) -> u32;
    /// WS_VISIBLE alone, for a window whose parent is hidden.
    fn set_visible_style(&mut self, hwnd: u64, show: bool);
    fn restore_max(&mut self, hwnd: u64) -> bool;
    fn set_restore_max(&mut self, hwnd: u64, on: bool);
    /// The placement refreshed from the current rectangle.
    fn placement(&mut self, hwnd: u64) -> WindowPlacement;
    /// The slot a minimized window takes, starting from `point`.
    fn minimized_pos(&mut self, hwnd: u64, point: (i32, i32)) -> (i32, i32);
    /// SM_CXMINIMIZED and SM_CYMINIMIZED.
    fn minimized_size(&mut self) -> (i32, i32);
    fn min_max_info(&mut self, hwnd: u64) -> MinMaxInfo;
    fn focus(&mut self) -> Option<u64>;
    /// 0 clears the focus.
    fn set_focus(&mut self, hwnd: u64);
    /// The tree parent; `None` for a window of the desktop.
    fn parent(&mut self, hwnd: u64) -> Option<u64>;
    /// The window and every ancestor visible.
    fn window_visible(&mut self, hwnd: u64) -> bool;
    fn send(&mut self, hwnd: u64, message: u32, wparam: u64, lparam: u64) -> u64;
    /// SetWindowPos with HWND_TOP.
    fn set_window_pos(&mut self, hwnd: u64, rect: WindowRect, swp: u32);
    fn win_event(&mut self, event: u32, hwnd: u64);
    fn active(&mut self) -> Option<u64>;
    fn activate_other(&mut self, hwnd: u64);
    fn take_need_size(&mut self, hwnd: u64) -> bool;
    /// WM_SIZE, then WM_MOVE, with the client geometry.
    fn send_size(&mut self, hwnd: u64);
    /// The window is its own root (GA_ROOT).
    fn is_root(&mut self, hwnd: u64) -> bool;
    /// Offer HCBT_MINMAX with `cmd` to the CBT hook; true when it vetoes.
    fn cbt_minmax(&mut self, hwnd: u64, cmd: u32) -> bool;
}

const EMPTY: WindowRect = WindowRect { left: 0, top: 0, right: 0, bottom: 0 };

fn is_minimize(cmd: u32) -> bool { matches!(cmd, SW_SHOWMINNOACTIVE | SW_SHOWMINIMIZED | SW_FORCEMINIMIZE | SW_MINIMIZE) }

fn icon_rect(h: &mut impl ShowHost, point: (i32, i32)) -> WindowRect {
    let (cx, cy) = h.minimized_size();
    WindowRect { left: point.0, top: point.1, right: point.0.saturating_add(cx), bottom: point.1.saturating_add(cy) }
}

fn empty(r: &WindowRect) -> bool { r.right <= r.left || r.bottom <= r.top }

/// Minimize, maximize or restore `hwnd`'s state for `cmd`: the style bits,
/// restore-to-maximized, and the rectangle the window takes in `rect`.
/// Answers the SetWindowPos flags the change needs.
/// # C: O(host calls) plus WM_QUERYOPEN and WM_GETMINMAXINFO; # Sleeps: yes
pub(crate) fn window_min_maximize(h: &mut impl ShowHost, hwnd: u64, cmd: u32, rect: &mut WindowRect) -> u32 {
    let mut swp = 0;
    let wpl = h.placement(hwnd);
    if h.cbt_minmax(hwnd, cmd) { return SWP_NOSIZE | SWP_NOMOVE; }
    let Some(style) = h.style(hwnd) else { return SWP_NOSIZE | SWP_NOMOVE; };
    if style & WS_MINIMIZE != 0 {
        if is_minimize(cmd) {
            let point = h.minimized_pos(hwnd, wpl.min_pos);
            *rect = icon_rect(h, point);
            return SWP_NOSIZE | SWP_NOMOVE;
        }
        if h.send(hwnd, WM_QUERYOPEN, 0, 0) == 0 { return SWP_NOSIZE | SWP_NOMOVE; }
        swp |= SWP_NOCOPYBITS;
    }
    match cmd {
        SW_SHOWMINNOACTIVE | SW_SHOWMINIMIZED | SW_FORCEMINIMIZE | SW_MINIMIZE => {
            let zoomed = h.style(hwnd).unwrap_or(0) & WS_MAXIMIZE != 0;
            h.set_restore_max(hwnd, zoomed);
            if h.focus() == Some(hwnd) {
                let child = h.style(hwnd).unwrap_or(0) & WS_CHILD != 0;
                let target = if child { h.parent(hwnd).unwrap_or(0) } else { 0 };
                h.set_focus(target);
            }
            let old = h.set_style_bits(hwnd, WS_MINIMIZE, WS_MAXIMIZE);
            let point = h.minimized_pos(hwnd, wpl.min_pos);
            if old & WS_MINIMIZE == 0 { swp |= SWP_STATECHANGED; }
            *rect = icon_rect(h, point);
            swp |= SWP_NOCOPYBITS;
        }
        SW_MAXIMIZE => {
            let old = h.style(hwnd).unwrap_or(0);
            if old & WS_MAXIMIZE != 0 && old & WS_VISIBLE != 0 { return SWP_NOSIZE | SWP_NOMOVE; }
            let minmax = h.min_max_info(hwnd);
            let old = h.set_style_bits(hwnd, WS_MAXIMIZE, WS_MINIMIZE);
            if old & WS_MINIMIZE != 0 { h.set_restore_max(hwnd, true); }
            if old & WS_MAXIMIZE == 0 { swp |= SWP_STATECHANGED; }
            *rect = maximized_window(&minmax);
        }
        SW_SHOWNOACTIVATE | SW_SHOWNORMAL | SW_RESTORE | SW_SHOWDEFAULT => {
            if cmd == SW_SHOWNOACTIVATE { h.set_restore_max(hwnd, false); }
            let old = h.set_style_bits(hwnd, 0, WS_MINIMIZE | WS_MAXIMIZE);
            if old & WS_MINIMIZE != 0 {
                if h.restore_max(hwnd) {
                    let minmax = h.min_max_info(hwnd);
                    h.set_style_bits(hwnd, WS_MAXIMIZE, 0);
                    *rect = maximized_window(&minmax);
                    return swp | SWP_STATECHANGED;
                }
            } else if old & WS_MAXIMIZE == 0 { return swp; }
            swp |= SWP_STATECHANGED;
            *rect = wpl.normal;
        }
        _ => {}
    }
    swp
}

/// ShowWindow: answers whether the window was visible before.
/// # C: O(host calls) plus the sends and the position transaction; # Sleeps: yes
pub(crate) fn show_window(h: &mut impl ShowHost, hwnd: u64, cmd: u32) -> bool {
    let Some(style) = h.style(hwnd) else { return false; };
    let was_visible = style & WS_VISIBLE != 0;
    let mut show_flag = true;
    let mut new_pos = EMPTY;
    let mut swp = 0;
    let mut cmd = cmd;
    let shape = style & (WS_POPUP | WS_CHILD);
    if (shape == 0 || style & (WS_POPUP | WS_CHILD | WS_CAPTION) == WS_POPUP | WS_CAPTION) && !h.has_owner(hwnd) {
        if let Some(startup) = h.take_startup_show() {
            if matches!(cmd, SW_SHOW | SW_SHOWNORMAL | SW_SHOWDEFAULT) { cmd = startup; }
        }
    }
    let child = style & WS_CHILD != 0;
    match cmd {
        SW_HIDE => {
            if !was_visible { return was_visible; }
            show_flag = false;
            swp |= SWP_HIDEWINDOW | SWP_NOSIZE | SWP_NOMOVE;
            if child { swp |= SWP_NOACTIVATE | SWP_NOZORDER; }
        }
        SW_SHOWMINNOACTIVE | SW_MINIMIZE | SW_FORCEMINIMIZE | SW_SHOWMINIMIZED => {
            if cmd != SW_SHOWMINIMIZED { swp |= SWP_NOACTIVATE | SWP_NOZORDER; }
            swp |= SWP_SHOWWINDOW | SWP_FRAMECHANGED;
            swp |= window_min_maximize(h, hwnd, cmd, &mut new_pos);
            if style & WS_MINIMIZE != 0 && was_visible { return was_visible; }
        }
        SW_SHOWMAXIMIZED => {
            if !was_visible { swp |= SWP_SHOWWINDOW; }
            swp |= SWP_FRAMECHANGED;
            swp |= window_min_maximize(h, hwnd, SW_MAXIMIZE, &mut new_pos);
            if style & WS_MAXIMIZE != 0 && was_visible { return was_visible; }
        }
        SW_SHOWNA => {
            swp |= SWP_NOACTIVATE | SWP_SHOWWINDOW | SWP_NOSIZE | SWP_NOMOVE;
            if child { swp |= SWP_NOZORDER; }
        }
        SW_SHOW => {
            if was_visible { return was_visible; }
            swp |= SWP_SHOWWINDOW | SWP_NOSIZE | SWP_NOMOVE;
            if child { swp |= SWP_NOACTIVATE | SWP_NOZORDER; }
        }
        SW_SHOWNOACTIVATE | SW_RESTORE | SW_SHOWNORMAL | SW_SHOWDEFAULT => {
            if cmd == SW_SHOWNOACTIVATE { swp |= SWP_NOACTIVATE | SWP_NOZORDER; }
            if !was_visible { swp |= SWP_SHOWWINDOW; }
            if style & (WS_MINIMIZE | WS_MAXIMIZE) != 0 {
                swp |= SWP_FRAMECHANGED;
                swp |= window_min_maximize(h, hwnd, cmd, &mut new_pos);
            } else {
                if was_visible { return was_visible; }
                swp |= SWP_NOSIZE | SWP_NOMOVE;
            }
            if child && swp & SWP_STATECHANGED == 0 { swp |= SWP_NOACTIVATE | SWP_NOZORDER; }
        }
        _ => return was_visible,
    }
    if (show_flag != was_visible || cmd == SW_SHOWNA) && cmd != SW_SHOWMAXIMIZED && swp & SWP_STATECHANGED == 0 {
        h.send(hwnd, WM_SHOWWINDOW, show_flag as u64, 0);
        if h.style(hwnd).is_none() { return was_visible; }
    }
    // The display's own show step: a minimized top-level window is parked
    // off screen.
    if !empty(&new_pos) {
        let now = h.style(hwnd).unwrap_or(0);
        if now & WS_CHILD == 0 && now & WS_MINIMIZE != 0 && (new_pos.left != ICONIC_PARK || new_pos.top != ICONIC_PARK) {
            let (dx, dy) = (ICONIC_PARK - new_pos.left, ICONIC_PARK - new_pos.top);
            new_pos = WindowRect { left: ICONIC_PARK, top: ICONIC_PARK, right: new_pos.right + dx, bottom: new_pos.bottom + dy };
            swp &= !(SWP_NOMOVE | SWP_NOCLIENTMOVE);
        }
    }
    let parent = h.parent(hwnd);
    if parent.is_some_and(|parent| !h.window_visible(parent)) && swp & SWP_STATECHANGED == 0 {
        h.set_visible_style(hwnd, show_flag);
    } else {
        h.set_window_pos(hwnd, new_pos, swp);
    }
    let new_style = h.style(hwnd).unwrap_or(style);
    if (style ^ new_style) & WS_MINIMIZE != 0 {
        h.win_event(if new_style & WS_MINIMIZE != 0 { EVENT_SYSTEM_MINIMIZESTART } else { EVENT_SYSTEM_MINIMIZEEND }, hwnd);
    }
    if cmd == SW_HIDE {
        if h.active() == Some(hwnd) { h.activate_other(hwnd); }
        if h.focus() == Some(hwnd) { let parent = h.parent(hwnd).unwrap_or(0); h.set_focus(parent); }
        return was_visible;
    }
    if h.style(hwnd).is_none() { return was_visible; }
    if h.take_need_size(hwnd) { h.send_size(hwnd); }
    if style & WS_MINIMIZE != 0 {
        h.set_focus(hwnd);
        if h.is_root(hwnd) && swp & SWP_NOACTIVATE == 0 { h.send(hwnd, WM_ACTIVATE, WA_ACTIVE, 0); }
    }
    was_visible
}

/// Creation's minimize or maximize of a window created with WS_MINIMIZE or
/// WS_MAXIMIZE: the style bits come off and the transition puts the state
/// back with its rectangle; activation only for a visible top-level window
/// while nothing is active. # C: as `window_min_maximize`; # Sleeps: yes
pub(crate) fn create_min_max(h: &mut impl ShowHost, hwnd: u64) {
    let style = h.set_style_bits(hwnd, 0, WS_MINIMIZE | WS_MAXIMIZE);
    if style & (WS_MINIMIZE | WS_MAXIMIZE) == 0 { return; }
    let cmd = if style & WS_MINIMIZE != 0 { SW_MINIMIZE } else { SW_MAXIMIZE };
    let mut pos = EMPTY;
    let mut swp = window_min_maximize(h, hwnd, cmd, &mut pos) | SWP_FRAMECHANGED;
    if style & WS_VISIBLE == 0 || style & WS_CHILD != 0 || h.active().is_some() { swp |= SWP_NOACTIVATE; }
    h.set_window_pos(hwnd, pos, swp);
}
