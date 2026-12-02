//! Activation and focus, straight line against one host that owns the active,
//! focus and foreground records, the sends and the CBT hook: the reference
//! `set_active_window`, `set_focus_window`, `NtUserSetFocus` and
//! `set_foreground_window`. Every notification is sent, in order; nothing is
//! posted. Window handles are `u64`, zero for none.
use alloc::vec::Vec;
use ipc::win32_window::styles::{WS_CHILD, WS_DISABLED, WS_MINIMIZE, WS_POPUP};
use crate::nt_window::internal_message::WM_WINE_SETACTIVEWINDOW;
use crate::nt_window::winproc::cbt::{activate_record, CbtParam, HCBT_ACTIVATE, HCBT_SETFOCUS};

pub(crate) const WM_ACTIVATE: u32 = 0x0006;
pub(crate) const WM_SETFOCUS: u32 = 0x0007;
pub(crate) const WM_KILLFOCUS: u32 = 0x0008;
pub(crate) const WM_ACTIVATEAPP: u32 = 0x001c;
pub(crate) const WM_CANCELMODE: u32 = 0x001f;
pub(crate) const WM_NCACTIVATE: u32 = 0x0086;
pub(crate) const WM_PARENTNOTIFY: u32 = 0x0210;
pub(crate) const WM_IME_INTERNAL: u32 = 0x0287;
pub(crate) const WM_QUERYNEWPALETTE: u32 = 0x030f;
pub(crate) const WM_PALETTEISCHANGING: u32 = 0x0310;
pub(crate) const WA_INACTIVE: u64 = 0;
pub(crate) const WA_ACTIVE: u64 = 1;
pub(crate) const WA_CLICKACTIVE: u64 = 2;
/// WM_ACTIVATE's high word for a minimized window.
pub(crate) const ACTIVATE_MINIMIZED: u64 = 0x20 << 16;
pub(crate) const IME_INTERNAL_ACTIVATE: u64 = 0x17;
pub(crate) const IME_INTERNAL_DEACTIVATE: u64 = 0x18;
pub(crate) const EVENT_SYSTEM_FOREGROUND: u32 = 0x0003;
pub(crate) const EVENT_OBJECT_FOCUS: u32 = 0x8005;
pub(crate) const OBJID_WINDOW: i32 = 0;
pub(crate) const OBJID_CLIENT: i32 = -4;
pub(crate) const ERROR_INVALID_WINDOW_HANDLE: u32 = 1400;

/// The foreground record's answer (`set_foreground_window` on the server).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Foreground {
    /// The active window of the input that held the foreground.
    pub previous: u64,
    /// That input is not the caller's: its thread deactivates itself.
    pub send_old: bool,
    /// The new foreground input is not the caller's: its thread activates.
    pub send_new: bool,
}

/// The records, window facts and effects activation needs. No call holds a
/// lock across another.
pub(crate) trait ActivationHost {
    fn active(&mut self) -> u64;
    fn focus(&mut self) -> u64;
    /// GetForegroundWindow: the foreground input's active window.
    fn foreground(&mut self) -> u64;
    /// Record the active window, answering the previous; `None` refused.
    fn set_active_record(&mut self, hwnd: u64) -> Option<u64>;
    /// Record the focus window, answering the previous; `None` refused.
    fn set_focus_record(&mut self, hwnd: u64) -> Option<u64>;
    /// Make `hwnd`'s input the foreground one; `None` for no window.
    fn set_foreground_record(&mut self, hwnd: u64, internal: bool) -> Option<Foreground>;
    fn is_window(&mut self, hwnd: u64) -> bool;
    fn style(&mut self, hwnd: u64) -> u32;
    /// GA_PARENT; zero for a window of the desktop or the message parent.
    fn parent(&mut self, hwnd: u64) -> u64;
    /// The window sits directly under the message-only parent.
    fn message_only(&mut self, hwnd: u64) -> bool;
    /// GA_ROOT.
    fn root(&mut self, hwnd: u64) -> u64;
    /// The window's thread, zero for none.
    fn thread(&mut self, hwnd: u64) -> u64;
    /// The desktop's top-level windows, top first.
    fn top_levels(&mut self) -> Vec<u64>;
    /// The default IME window serving `hwnd`, zero for none.
    fn default_ime(&mut self, hwnd: u64) -> u64;
    fn send(&mut self, hwnd: u64, message: u32, wparam: u64, lparam: u64) -> u64;
    /// SendNotifyMessage: queued for the window's thread, not waited on.
    fn notify(&mut self, hwnd: u64, message: u32, wparam: u64, lparam: u64);
    /// WM_PALETTEISCHANGING to every top-level window, bounded wait.
    fn broadcast(&mut self, message: u32, wparam: u64);
    /// Post to the desktop window.
    fn post_desktop(&mut self, message: u32, wparam: u64, lparam: u64);
    fn win_event(&mut self, event: u32, hwnd: u64, object_id: i32);
    /// Offer one CBT code; true when the hook vetoes.
    fn cbt(&mut self, code: i32, wparam: u64, param: CbtParam<'_>) -> bool;
    /// The display driver's activation of the foreground window.
    fn display_activate(&mut self, hwnd: u64, previous: u64);
    /// The desktop window; making it the foreground leaves no foreground input.
    fn desktop(&mut self) -> u64;
}

fn iconic(h: &mut impl ActivationHost, hwnd: u64) -> u64 { if h.style(hwnd) & WS_MINIMIZE != 0 { ACTIVATE_MINIMIZED } else { 0 } }

/// Change the focus window: WM_KILLFOCUS to the old one, WM_SETFOCUS to the
/// new one, with the IME window told of each. Answers the previous focus.
/// # C: O(host calls) plus the sends; # Sleeps: yes
pub(crate) fn set_focus_window(h: &mut impl ActivationHost, hwnd: u64) -> u64 {
    let Some(previous) = h.set_focus_record(hwnd) else { return 0; };
    if previous == hwnd { return previous; }
    if previous != 0 {
        h.send(previous, WM_KILLFOCUS, hwnd, 0);
        let ime = h.default_ime(previous);
        if ime != 0 { h.send(ime, WM_IME_INTERNAL, IME_INTERNAL_DEACTIVATE, previous as u32 as u64); }
        // A procedure that moved the focus meanwhile has the last word.
        if hwnd != h.focus() { return previous; }
    }
    if h.is_window(hwnd) {
        let ime = h.default_ime(hwnd);
        if ime != 0 { h.send(ime, WM_IME_INTERNAL, IME_INTERNAL_ACTIVATE, hwnd as u32 as u64); }
        h.win_event(EVENT_OBJECT_FOCUS, hwnd, OBJID_CLIENT);
        h.send(hwnd, WM_SETFOCUS, previous, 0);
    }
    previous
}

fn activation_done(h: &mut impl ActivationHost, hwnd: u64, previous: u64) {
    if hwnd != 0 && hwnd == h.foreground() { h.display_activate(hwnd, previous); }
}

/// Make `hwnd` (zero: none) the active window. `mouse` reports a click,
/// `focus` moves the focus into the window, `new_active_thread` names the
/// thread taking activation in WM_ACTIVATEAPP (zero: the window's own).
/// Answers the previous active window, `None` when refused.
/// # C: O(host calls + top levels) plus the sends; # Sleeps: yes
pub(crate) fn set_active_window(h: &mut impl ActivationHost, hwnd: u64, mouse: bool, focus: bool, new_active_thread: u64) -> Option<u64> {
    let previous = h.active();
    if previous == hwnd { activation_done(h, hwnd, previous); return Some(hwnd); }
    let mut cbt = activate_record(mouse, previous);
    if h.cbt(HCBT_ACTIVATE, hwnd, CbtParam::Record(&mut cbt)) { return None; }
    if h.is_window(previous) {
        h.send(previous, WM_NCACTIVATE, 0, hwnd);
        let wparam = WA_INACTIVE | iconic(h, previous);
        h.send(previous, WM_ACTIVATE, wparam, hwnd);
    }
    let previous = h.set_active_record(hwnd)?;
    if previous == hwnd { activation_done(h, hwnd, previous); return Some(previous); }
    if hwnd != 0 {
        h.win_event(EVENT_SYSTEM_FOREGROUND, hwnd, OBJID_WINDOW);
        if h.send(hwnd, WM_QUERYNEWPALETTE, 0, 0) != 0 { h.broadcast(WM_PALETTEISCHANGING, hwnd); }
        if !h.is_window(hwnd) { return None; }
    }
    let old_thread = if previous != 0 { h.thread(previous) } else { 0 };
    let new_thread = if hwnd != 0 { h.thread(hwnd) } else { 0 };
    if old_thread != new_thread {
        let list = h.top_levels();
        if old_thread != 0 {
            let taking = if new_active_thread == 0 { new_thread } else { new_active_thread };
            for &window in &list { if h.thread(window) == old_thread { h.send(window, WM_ACTIVATEAPP, 0, taking); } }
        }
        if new_thread != 0 {
            for &window in &list { if h.thread(window) == new_thread { h.send(window, WM_ACTIVATEAPP, 1, old_thread); } }
        }
    }
    if h.is_window(hwnd) {
        let foreground = u64::from(hwnd == h.foreground());
        h.send(hwnd, WM_NCACTIVATE, foreground, previous);
        let wparam = if mouse { WA_CLICKACTIVE } else { WA_ACTIVE } | iconic(h, hwnd);
        h.send(hwnd, WM_ACTIVATE, wparam, previous);
        if h.parent(hwnd) == 0 { h.post_desktop(WM_PARENTNOTIFY, u64::from(WM_NCACTIVATE), hwnd); }
    }
    // The focus moves in only while the window is still the active one.
    if focus && hwnd == h.active() {
        let current = h.focus();
        if current == 0 || hwnd == 0 || h.root(current) != hwnd { set_focus_window(h, hwnd); }
    }
    activation_done(h, hwnd, previous);
    Some(previous)
}

/// Make `hwnd`'s input the foreground one and `hwnd` its active window. A
/// window of another input is activated by its own thread through
/// WM_WINE_SETACTIVEWINDOW, as the old foreground input is deactivated.
/// # C: as `set_active_window`; # Sleeps: yes
pub(crate) fn set_foreground_window(h: &mut impl ActivationHost, hwnd: u64, mouse: bool, internal: bool) -> bool {
    let new_thread = h.thread(hwnd);
    let Some(fg) = h.set_foreground_record(hwnd, internal) else { return false; };
    if fg.previous == hwnd { return true; }
    let mut ret = true;
    if fg.send_old { h.notify(fg.previous, WM_WINE_SETACTIVEWINDOW, 0, new_thread); }
    else if fg.send_new { ret = set_active_window(h, 0, mouse, true, new_thread).is_some(); }
    if fg.send_new { h.notify(hwnd, WM_WINE_SETACTIVEWINDOW, hwnd, 0); }
    else { ret = set_active_window(h, hwnd, mouse, true, 0).is_some(); }
    ret
}

/// NtUserSetFocus: the previous focus, zero when refused; Err carries the
/// Win32 error. A minimized or disabled window or ancestor refuses, and the
/// window's top is activated first. # C: O(depth + host calls) plus the sends; # Sleeps: yes
pub(crate) fn set_focus(h: &mut impl ActivationHost, hwnd: u64) -> Result<u64, u32> {
    let previous = h.focus();
    if hwnd != 0 {
        if !h.is_window(hwnd) { return Err(ERROR_INVALID_WINDOW_HANDLE); }
        if hwnd == previous { return Ok(previous); }
        let mut top = hwnd;
        loop {
            let style = h.style(top);
            if style & (WS_MINIMIZE | WS_DISABLED) != 0 { return Ok(0); }
            if style & WS_CHILD == 0 { break; }
            if h.message_only(top) { return Ok(0); }
            let parent = h.parent(top);
            if parent == 0 {
                if style & (WS_POPUP | WS_CHILD) == WS_CHILD { return Ok(0); }
                break;
            }
            top = parent;
        }
        if h.cbt(HCBT_SETFOCUS, hwnd, CbtParam::Value(previous)) { return Ok(0); }
        let active = h.active();
        if active == 0 && !set_foreground_window(h, top, false, false) { return Ok(0); }
        if top != active {
            if set_active_window(h, top, false, false, 0).is_none() { return Ok(0); }
            if !h.is_window(hwnd) { return Ok(0); }
            if top != h.active() { return Ok(0); }
        }
    } else {
        if previous == 0 { return Ok(0); }
        if h.cbt(HCBT_SETFOCUS, 0, CbtParam::Value(previous)) { return Ok(0); }
    }
    Ok(set_focus_window(h, hwnd))
}

/// NtUserSetActiveWindow: a pure child answers the active window; an
/// unknown window is ERROR_INVALID_WINDOW_HANDLE.
/// # C: as `set_active_window`; # Sleeps: yes
pub(crate) fn set_active_window_call(h: &mut impl ActivationHost, hwnd: u64) -> Result<u64, u32> {
    if hwnd != 0 {
        if !h.is_window(hwnd) { return Err(ERROR_INVALID_WINDOW_HANDLE); }
        if h.style(hwnd) & (WS_POPUP | WS_CHILD) == WS_CHILD { return Ok(h.active()); }
    }
    Ok(set_active_window(h, hwnd, false, true, 0).unwrap_or(0))
}

/// WM_WINE_SETACTIVEWINDOW on the receiving window `hwnd`'s thread: a
/// deactivation of the foreground window itself is dropped.
/// # C: as `set_active_window`; # Sleeps: yes
pub(crate) fn set_active_window_message(h: &mut impl ActivationHost, hwnd: u64, window: u64, new_active_thread: u64) -> u64 {
    if window == 0 && h.foreground() == hwnd { return 0; }
    set_active_window(h, window, false, true, new_active_thread).unwrap_or(0)
}

/// The display's focus change for `hwnd`, on the window's own thread: gaining
/// it makes the window the foreground one (internally); losing it, while the
/// window is the foreground one, cancels its modes and hands the foreground
/// to the desktop. # C: as `set_foreground_window`; # Sleeps: yes
pub(crate) fn display_focus(h: &mut impl ActivationHost, hwnd: u64, focused: bool) {
    if focused { let _ = set_foreground_window(h, hwnd, false, true); return; }
    if hwnd != h.foreground() { return; }
    if h.style(hwnd) & WS_MINIMIZE == 0 { h.send(hwnd, WM_CANCELMODE, 0, 0); }
    if hwnd == h.foreground() {
        let desktop = h.desktop();
        let _ = set_foreground_window(h, desktop, false, true);
    }
}

/// What a committed SetWindowPos owes activation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PositionActivation { Nothing, ChildActivate, Foreground }

pub(crate) const SWP_NOACTIVATE: u32 = 0x0010;
pub(crate) const SWP_HIDEWINDOW: u32 = 0x0080;
pub(crate) const WM_CHILDACTIVATE: u32 = 0x0022;

/// A position without SWP_NOACTIVATE or SWP_HIDEWINDOW sends a pure child
/// WM_CHILDACTIVATE and makes any other unminimized window the foreground
/// one, after the commit. `style` is read after the commit. # C: O(1)
pub(crate) const fn position_activation(flags: u32, style: u32) -> PositionActivation {
    if flags & (SWP_NOACTIVATE | SWP_HIDEWINDOW) != 0 { return PositionActivation::Nothing; }
    if style & (WS_CHILD | WS_POPUP) == WS_CHILD { return PositionActivation::ChildActivate; }
    if style & WS_MINIMIZE != 0 { return PositionActivation::Nothing; }
    PositionActivation::Foreground
}

/// The window a hide or destruction of the active `hwnd` hands activation
/// to: the foreground moves to `next` when `hwnd` held it (or none did);
/// otherwise `next` is made active and the activation dropped again.
/// # C: as `set_foreground_window`; # Sleeps: yes
pub(crate) fn activate_other_window(h: &mut impl ActivationHost, hwnd: u64, next: u64) {
    let fg = h.foreground();
    if (fg == 0 || hwnd == fg) && set_foreground_window(h, next, false, false) { return; }
    if set_active_window_call(h, next).unwrap_or(0) != 0 { let _ = set_active_window_call(h, 0); }
}
