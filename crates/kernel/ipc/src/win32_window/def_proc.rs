//! Default window procedure: the one decision table for every message that
//! reaches the default procedure. The executor carries the action out; no
//! other module answers a default-procedure message.
//!
//! Module manifest: `uapi.rs` holds the message, command and result numbers
//! this table decides that no other owner defines.
use super::*;
use super::styles::{WS_CHILD, WS_DISABLED, WS_MINIMIZE, WS_POPUP, WS_THICKFRAME, WS_VISIBLE};
use super::hardware::{WM_APPCOMMAND, WM_CONTEXTMENU, WM_MOUSEACTIVATE};
use super::nonclient_menu as nc;

#[path = "def_proc/uapi.rs"]
pub mod uapi;
use uapi::*;

/// What the default procedure does with one message.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DefaultAction {
    Return(i64),
    /// WM_CLOSE: destroy the window.
    Destroy,
    /// WM_PAINT: the BeginPaint/EndPaint validation sequence.
    Paint,
    /// WM_ERASEBKGND / WM_ICONERASEBKGND with the class brush.
    EraseBackground,
    /// WM_CTLCOLOR*: colours and brush for the control kind `message` names.
    ControlColor { message: u32 },
    /// WM_SETCURSOR: parent first, then the hit-test cursor.
    SetCursor,
    /// WM_MOUSEACTIVATE: parent first, then the activation policy.
    MouseActivate,
    NonclientPaint,
    NonclientCalcSize,
    /// WM_NCHITTEST: the menu bar band first, else `fallback`.
    NonclientHitTest { fallback: i64 },
    /// WM_NCACTIVATE: record the caption state and answer TRUE.
    NonclientActivate { active: bool },
    /// Menu bar entry and the keyboard menu state machine.
    Menu,
    /// WM_SYSCOMMAND SC_HSCROLL/SC_VSCROLL: modal tracking of standard `bar`
    /// from the screen point in lParam.
    TrackScroll { bar: i32 },
    SetText,
    GetText,
    GetTextLength,
    /// Send `message` to `target`; answer its result when `answer`, else 0.
    Send { target: WindowId, message: u32, wparam: u64, lparam: i64, answer: bool },
    /// WM_ACTIVATE of a window being activated and not minimized.
    SetFocus,
    /// WM_CANCELMODE: leave menu mode and release this window's capture.
    CancelMode,
    /// WM_SETREDRAW: allow (true) or suppress (false) redrawing.
    SetRedraw(bool),
    /// WM_SYNCPAINT: erase now, including children.
    SyncPaint,
    /// WM_SYSCOMMAND minimize/maximize/restore: ShowWindow with this command,
    /// owned popups following.
    Show { command: u32, popups: Option<bool> },
    /// WM_WINDOWPOSCHANGING of a sizable or overlapped window: unless the
    /// position keeps its size, clamp the size to the WM_GETMINMAXINFO
    /// tracking limits, the minimum only when not `minimized`.
    WindowPosChanging { minimized: bool },
    /// WM_SHOWWINDOW from ShowOwnedPopups: mark the popup and hide it
    /// (`show` false), or clear the mark and show it without activation.
    ShowOwnedPopup { show: bool },
    /// WM_WINDOWPOSCHANGED: send `WM_MOVE` and `WM_SIZE` with the client
    /// geometry, as the committed position's flags call for
    /// (`SizeMessages::for_flags`).
    WindowPosChanged(super::SizeMessages),
}

impl WindowManager {
    /// Decide one default-procedure message. `None` is a message the default
    /// procedure does not handle: it answers 0. # C: O(N_windows)
    pub fn default_action(&self, id: WindowId, message: u32, wparam: u64, lparam: i64) -> Option<DefaultAction> {
        use DefaultAction::*;
        let record = self.get(id)?;
        let child = record.style & WS_CHILD != 0;
        let parent = self.relative_parent(id);
        Some(match message {
            WM_NCCREATE => Return((lparam != 0) as i64),
            WM_NCDESTROY => Return(0),
            WM_CLOSE => Destroy,
            WM_PAINT => Paint,
            WM_ERASEBKGND | WM_ICONERASEBKGND => EraseBackground,
            WM_CTLCOLORMSGBOX..=WM_CTLCOLORSTATIC => ControlColor { message },
            // The legacy form names the control kind in the high word.
            WM_CTLCOLOR => ControlColor { message: WM_CTLCOLORMSGBOX + ((lparam as u64 >> 16) & 0xffff) as u32 },
            WM_SETCURSOR => SetCursor,
            WM_MOUSEACTIVATE => MouseActivate,
            WM_NCPAINT => NonclientPaint,
            WM_NCCALCSIZE => NonclientCalcSize,
            WM_NCHITTEST => NonclientHitTest { fallback: self.client_hit(id, lparam) },
            WM_NCACTIVATE => NonclientActivate { active: wparam != 0 },
            WM_ISACTIVEICON => Return(record.nc_active as i64),
            nc::WM_NCLBUTTONDBLCLK => match nc::nc_scroll_sys_command(wparam as u16 as i16) {
                Some(command) => Send { target: id, message: nc::WM_SYSCOMMAND, wparam: command as u64, lparam, answer: false },
                None => Return(0),
            },
            nc::WM_NCLBUTTONDOWN | nc::WM_KEYDOWN | nc::WM_KEYUP | nc::WM_SYSKEYDOWN | nc::WM_SYSKEYUP | nc::WM_SYSCHAR => Menu,
            nc::WM_SYSCOMMAND => self.sys_command(id, record.style, wparam),
            WM_SETTEXT => SetText,
            WM_GETTEXT => GetText,
            WM_GETTEXTLENGTH => GetTextLength,
            WM_NOTIFYFORMAT => Return(default_notify_format(record.unicode)),
            WM_QUERYOPEN | WM_QUERYENDSESSION => Return(1),
            WM_VKEYTOITEM | WM_CHARTOITEM => Return(NO_ITEM),
            WM_DROPOBJECT => Return(DRAG_FILE),
            WM_QUERYDROPOBJECT => Return((record.ex_style & WS_EX_ACCEPTFILES != 0) as i64),
            WM_MOUSEWHEEL | WM_MOUSEHWHEEL => match parent.filter(|_| child) {
                Some(target) => Send { target, message, wparam, lparam, answer: true },
                None => Return(0),
            },
            WM_HELP => match parent { Some(target) => Send { target, message, wparam, lparam, answer: false }, None => Return(0) },
            WM_APPCOMMAND => match parent { Some(target) => Send { target, message, wparam, lparam, answer: false }, None => Return(0) },
            WM_CONTEXTMENU => match parent.filter(|_| child) {
                Some(target) => Send { target, message, wparam: id.raw() as u64, lparam, answer: false },
                None => Return(0),
            },
            WM_RBUTTONUP => {
                let (x, y) = self.client_to_screen(id, lparam)?;
                Send { target: id, message: WM_CONTEXTMENU, wparam: id.raw() as u64, lparam: make_lparam(x, y), answer: false }
            }
            WM_XBUTTONUP => {
                let button = (wparam >> 16) & 0xffff;
                if button != XBUTTON1 && button != XBUTTON2 { return Some(Return(0)); }
                let command = (wparam & 0xffff) | ((FAPPCOMMAND_MOUSE | button) << 16);
                Send { target: id, message: WM_APPCOMMAND, wparam: id.raw() as u64, lparam: command as i64, answer: false }
            }
            WM_ACTIVATE => if wparam & 0xffff != WA_INACTIVE && record.style & WS_MINIMIZE == 0 { SetFocus } else { Return(0) },
            WM_CANCELMODE => CancelMode,
            WM_SETREDRAW => SetRedraw(wparam != 0),
            WM_SYNCPAINT => SyncPaint,
            WM_WINDOWPOSCHANGING => if record.style & WS_THICKFRAME != 0 || record.style & (WS_POPUP | WS_CHILD) == 0 {
                WindowPosChanging { minimized: record.style & WS_MINIMIZE != 0 } } else { Return(0) },
            WM_SHOWWINDOW => show_window_default(&record, wparam, lparam),
            WM_WINDOWPOSCHANGED => WindowPosChanged(self.size_messages(id)?),
            _ => return None,
        })
    }

    fn sys_command(&self, id: WindowId, style: u32, wparam: u64) -> DefaultAction {
        use DefaultAction::*;
        if style & WS_DISABLED != 0 { return Return(0); }
        let iconic = style & WS_MINIMIZE != 0;
        match wparam as u32 & 0xfff0 {
            nc::SC_MOUSEMENU | nc::SC_KEYMENU => Menu,
            nc::SC_CLOSE => Send { target: id, message: WM_CLOSE, wparam: 0, lparam: 0, answer: true },
            SC_MINIMIZE => Show { command: SW_MINIMIZE, popups: Some(false) },
            SC_MAXIMIZE => Show { command: SW_MAXIMIZE, popups: iconic.then_some(true) },
            SC_RESTORE => Show { command: SW_RESTORE, popups: iconic.then_some(true) },
            // Interactive move and size and the window-cycling commands are
            // handled without an answer.
            nc::SC_VSCROLL | nc::SC_HSCROLL => match nc::scroll_sys_command_bar(wparam as u32) {
                Some(bar) => TrackScroll { bar },
                None => Return(0),
            },
            SC_SIZE | SC_MOVE | SC_HOTKEY | SC_ARRANGE | SC_NEXTWINDOW | SC_PREVWINDOW => Return(0),
            SC_TASKLIST | SC_SCREENSAVE => Return(1),
            _ => Return(1),
        }
    }

    /// HTNOWHERE outside the window rectangle; inside it, HTCLIENT over the
    /// client area, the standard scroll bars' codes over them, else HTCLIENT.
    /// # C: O(N_windows)
    fn client_hit(&self, id: WindowId, lparam: i64) -> i64 {
        let x = lparam as u64 as u16 as i16 as i32;
        let y = (lparam as u64 >> 16) as u16 as i16 as i32;
        let Some(origin) = self.client_screen_origin(id).ok() else { return HTNOWHERE as i64; };
        let (Some(rect), Some(client), Some(record)) = (self.rect(id), self.client_rect_raw(id), self.get(id)) else { return HTNOWHERE as i64; };
        let left = origin.0 - (client.left - rect.left);
        let top = origin.1 - (client.top - rect.top);
        let inside = x >= left && x < left + (rect.right - rect.left) && y >= top && y < top + (rect.bottom - rect.top);
        if !inside { return HTNOWHERE as i64; }
        let screen = WindowRect { left: origin.0, top: origin.1, right: origin.0 + (client.right - client.left), bottom: origin.1 + (client.bottom - client.top) };
        if x >= screen.left && x < screen.right && y >= screen.top && y < screen.bottom { return HTCLIENT as i64; }
        let (cx, cy) = (crate::win32_gdi::system_metric_default(SM_CXVSCROLL).unwrap_or(0), crate::win32_gdi::system_metric_default(SM_CYHSCROLL).unwrap_or(0));
        nc::scroll_bar_hit_test(screen, record.style, record.ex_style, cx, cy, x, y).map_or(HTCLIENT as i64, |hit| hit as i64)
    }

    /// A client-relative point in a mouse lParam, in screen coordinates.
    /// # C: O(N_windows)
    fn client_to_screen(&self, id: WindowId, lparam: i64) -> Option<(i32, i32)> {
        let (dx, dy) = self.client_screen_origin(id).ok()?;
        Some(((lparam as u64 as u16 as i16 as i32).checked_add(dx)?, ((lparam as u64 >> 16) as u16 as i16 as i32).checked_add(dy)?))
    }
}

/// Default WM_NOTIFYFORMAT: the window's own character set, whatever the
/// query, so a control sends its notifications in the form its parent reads.
/// # C: O(1)
pub const fn default_notify_format(unicode: bool) -> i64 { if unicode { NFR_UNICODE } else { NFR_ANSI } }

/// WM_SHOWWINDOW: only a ShowOwnedPopups notice (nonzero lParam) to an owned
/// window whose visibility it would change acts; a re-show needs the mark the
/// hide left. # C: O(1)
fn show_window_default(record: &WindowRecord, wparam: u64, lparam: i64) -> DefaultAction {
    let (visible, show) = (record.style & WS_VISIBLE != 0, wparam != 0);
    if lparam == 0 || visible == show || record.owner.is_none() { return DefaultAction::Return(0); }
    if show && !record.needs_show_owned_popup { return DefaultAction::Return(0); }
    DefaultAction::ShowOwnedPopup { show }
}

fn make_lparam(x: i32, y: i32) -> i64 { ((x as u16 as u64) | ((y as u16 as u64) << 16)) as i64 }

#[cfg(test)]
#[path = "tests/def_proc.rs"]
mod tests;
