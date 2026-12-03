//! Default window procedure: the one decision table for every message that
//! reaches the default procedure. The executor carries the action out; no
//! other module answers a default-procedure message.
//!
//! Module manifest: `uapi.rs` holds the message, command and result numbers
//! this table decides that no other owner defines; `effects.rs` holds the
//! records an effect builds or reads and the decisions inside them;
//! `text.rs` the window-text messages' conversion between a caller's string
//! and the wide record.
use super::*;
use super::styles::{WS_CAPTION, WS_CHILD, WS_DISABLED, WS_EX_LAYERED, WS_MAXIMIZE, WS_MAXIMIZEBOX, WS_MINIMIZE, WS_POPUP,
    WS_THICKFRAME, WS_VISIBLE};
use super::hardware::{HTCAPTION, WM_APPCOMMAND, WM_CONTEXTMENU, WM_KEYF1, WM_LBUTTONDBLCLK, WM_MOUSEACTIVATE};
use super::{GCLP_HICON, GWL_STYLE};
use super::nonclient_menu as nc;
use super::hardware::WM_NCMOUSEMOVE;

#[path = "def_proc/uapi.rs"]
pub mod uapi;
#[path = "def_proc/effects.rs"]
pub mod effects;
#[path = "def_proc/text.rs"]
pub mod text;
use uapi::*;

/// Width of a pointer-sized class long.
const CLASS_LONG_PTR: usize = 8;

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
    /// WM_NCMOUSEMOVE over a standard bar, or WM_NCMOUSELEAVE: the scroll
    /// tracker's nonclient hover event for each named bar.
    ScrollHover { horizontal: bool, vertical: bool, leave: bool },
    /// WM_NCRBUTTONDOWN on the caption or the system-menu box: capture the
    /// pointer, wait for the right button to come up, then send WM_CONTEXTMENU
    /// if the release is over one of the two as well (`effects::right_press_context`).
    NcRightPress { hit: i64 },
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
    /// A client button press: forget any half-typed Alt or F10 menu opening.
    ResetKeyMenu,
    /// A double click on the system menu: close, unless the system menu's
    /// close item is disabled, grayed or absent.
    SystemMenuClose,
    /// Track the window's system menu at the screen point.
    PopupSystemMenu { x: i32, y: i32 },
    /// A top-level WM_CONTEXTMENU: track the system menu when the screen point
    /// hits the caption or system menu. `fallback` is the default
    /// WM_NCHITTEST answer at that point.
    ContextSystemMenu { x: i32, y: i32, fallback: i64 },
    /// WM_SETICON: install `icon` as `kind`; `caption` repaints the frame.
    SetIcon { kind: u64, icon: u64, caption: bool },
    /// WM_QUERYDRAGICON without a class icon: the first icon resource of
    /// `instance`, else the stock application icon.
    LoadDragIcon { instance: u64 },
    /// WM_KEYF1: send WM_HELP describing the window or the active menu.
    Help,
    /// WM_PRINT with these drawing options; answers TRUE.
    Print { flags: i64 },
    /// WM_STYLECHANGED of a layered window's style: recompute the frame when
    /// the STYLESTRUCT changes a frame-affecting bit.
    LayeredStyleChanged,
    /// WM_INPUTLANGCHANGEREQUEST: activate the requested layout.
    ActivateLayout(u64),
    /// WM_INPUTLANGCHANGE: record the thread's layout, then tell each child.
    InputLangChange,
    /// IME messages go to the default IME window unless it is the parent.
    ForwardToIme,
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
            WM_PAINT | WM_PAINTICON => Paint,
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
            WM_NCMOUSEMOVE => match wparam {
                h if h == nc::HTHSCROLL as u64 => ScrollHover { horizontal: true, vertical: false, leave: false },
                h if h == nc::HTVSCROLL as u64 => ScrollHover { horizontal: false, vertical: true, leave: false },
                _ => Return(0),
            },
            scroll_track::WM_NCMOUSELEAVE => ScrollHover { horizontal: record.style & super::styles::WS_HSCROLL != 0,
                vertical: record.style & super::styles::WS_VSCROLL != 0, leave: true },
            nc::WM_NCLBUTTONDOWN | nc::WM_KEYDOWN | nc::WM_KEYUP | nc::WM_SYSKEYDOWN | nc::WM_SYSKEYUP | nc::WM_SYSCHAR => Menu,
            WM_NCRBUTTONDOWN => if effects::context_opens_system_menu(wparam as u32 as i32 as i64) {
                NcRightPress { hit: wparam as u32 as i32 as i64 } } else { Return(0) },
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
                None => { let (x, y) = point_of(lparam); ContextSystemMenu { x, y, fallback: self.client_hit(id, lparam) } }
            },
            WM_RBUTTONUP => {
                let (x, y) = self.client_to_screen(id, lparam)?;
                Send { target: id, message: WM_CONTEXTMENU, wparam: id.raw() as u64, lparam: make_lparam(x, y), answer: false }
            }
            WM_XBUTTONUP | WM_NCXBUTTONUP => {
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
            WM_LBUTTONDBLCLK => double_click(id, record.style, HTCLIENT as u64, lparam),
            WM_NCLBUTTONDBLCLK => double_click(id, record.style, wparam, lparam),
            WM_LBUTTONDOWN | WM_RBUTTONDOWN | WM_MBUTTONDOWN => ResetKeyMenu,
            WM_POPUPSYSTEMMENU => { let (x, y) = point_of(lparam); PopupSystemMenu { x, y } }
            WM_SETICON => SetIcon { kind: wparam, icon: lparam as u64, caption: record.style & WS_CAPTION == WS_CAPTION },
            WM_GETICON => Return(self.window_icon(id, wparam) as i64),
            WM_QUERYDRAGICON => match self.class_long(id, GCLP_HICON, CLASS_LONG_PTR).unwrap_or(0) {
                0 => LoadDragIcon { instance: self.get_window_long_ptr(id, super::GWLP_HINSTANCE).unwrap_or(0) },
                icon => Return(icon as i64),
            },
            WM_KEYF1 => Help,
            WM_PRINT => if lparam & PRF_CHECKVISIBLE != 0 && !self.is_window_visible(id) { Return(0) } else { Print { flags: lparam } },
            WM_STYLECHANGED => if wparam as i32 == GWL_STYLE && record.ex_style & WS_EX_LAYERED != 0 { LayeredStyleChanged } else { Return(0) },
            WM_INPUTLANGCHANGEREQUEST => ActivateLayout(lparam as u64),
            WM_INPUTLANGCHANGE => InputLangChange,
            WM_IME_SETCONTEXT | WM_IME_COMPOSITION | WM_IME_STARTCOMPOSITION | WM_IME_ENDCOMPOSITION | WM_IME_NOTIFY => ForwardToIme,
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

    /// Default WM_NCHITTEST at a screen point, over the frame the window draws
    /// itself (`nonclient_frame::nonclient_hit`). # C: O(N_windows)
    pub fn client_hit(&self, id: WindowId, lparam: i64) -> i64 {
        use super::nonclient_frame::{nonclient_hit, own_styles, HitMetrics, ScrollBand};
        let x = lparam as u64 as u16 as i16 as i32;
        let y = (lparam as u64 >> 16) as u16 as i16 as i32;
        let Some(origin) = self.client_screen_origin(id).ok() else { return HTNOWHERE as i64; };
        let (Some(rect), Some(client), Some(record)) = (self.rect(id), self.client_rect_raw(id), self.get(id)) else { return HTNOWHERE as i64; };
        let left = origin.0 - (client.left - rect.left);
        let top = origin.1 - (client.top - rect.top);
        let window = WindowRect { left, top, right: left + (rect.right - rect.left), bottom: top + (rect.bottom - rect.top) };
        let screen = WindowRect { left: origin.0, top: origin.1, right: origin.0 + (client.right - client.left), bottom: origin.1 + (client.bottom - client.top) };
        let decorated = syscall::nt_compositor::managed::at_creation(record.style, record.ex_style);
        let (style, ex_style) = own_styles(record.style, record.ex_style, decorated);
        let has_menu = nc::window_has_menu_bar(record.style, record.ex_style, self.menu(id));
        let metric = |index| crate::win32_gdi::system_metric_default(index).unwrap_or(0);
        let m = HitMetrics { frame: (metric(SM_CXFRAME), metric(SM_CYFRAME)), dlg_frame: (metric(SM_CXDLGFRAME), metric(SM_CYDLGFRAME)),
            border: (metric(SM_CXBORDER), metric(SM_CYBORDER)), size: (metric(SM_CXSIZE), metric(SM_CYSIZE)) };
        let bars = ScrollBand { cx: metric(SM_CXVSCROLL), cy: metric(SM_CYHSCROLL) };
        nonclient_hit(window, screen, style, ex_style, has_menu, m, bars, x, y) as i64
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

/// WM_LBUTTONDBLCLK (as a client hit) and WM_NCLBUTTONDBLCLK: a minimized
/// window restores; the caption of a maximizable window toggles maximize; the
/// system menu closes; a nonclient scroll bar scrolls. # C: O(1)
fn double_click(id: WindowId, style: u32, hit: u64, lparam: i64) -> DefaultAction {
    let command = |command: u32| DefaultAction::Send { target: id, message: nc::WM_SYSCOMMAND, wparam: command as u64, lparam, answer: false };
    if style & WS_MINIMIZE != 0 { return command(SC_RESTORE); }
    match hit {
        h if h == HTCAPTION as u64 => if style & WS_MAXIMIZEBOX == 0 { DefaultAction::Return(0) }
            else { command(if style & WS_MAXIMIZE != 0 { SC_RESTORE } else { SC_MAXIMIZE }) },
        h if h == nc::HTSYSMENU as u64 => DefaultAction::SystemMenuClose,
        h => match nc::nc_scroll_sys_command(h as u16 as i16).filter(|_| h <= u16::MAX as u64) {
            Some(scroll) => command(scroll),
            None => DefaultAction::Return(0),
        },
    }
}

/// The signed screen point packed in a pointer lParam. # C: O(1)
fn point_of(lparam: i64) -> (i32, i32) { (lparam as u64 as u16 as i16 as i32, (lparam as u64 >> 16) as u16 as i16 as i32) }

fn make_lparam(x: i32, y: i32) -> i64 { ((x as u16 as u64) | ((y as u16 as u64) << 16)) as i64 }

#[cfg(test)]
#[path = "tests/def_proc.rs"]
mod tests;
