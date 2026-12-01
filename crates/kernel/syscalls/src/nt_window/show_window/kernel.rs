//! Live host for `show_window` and the entry points every show, MINMAXINFO
//! query and default WM_WINDOWPOSCHANGING take. No GUI lock is held across a
//! send, a usercopy or the position transaction.
use super::super::*;
use super::minmax::{self, Arrangement, MinMaxInfo, MinMaxInputs, Screen};
use super::policy::{self, ShowHost};
use super::super::winproc::{call_window_proc, CallKind, LParam};
use ipc::win32_window::{WindowId, WindowPlacement, WindowRect};
use ipc::win32_window::styles::{GW_OWNER, WS_VISIBLE};

const WM_GETMINMAXINFO: u32 = 0x0024;
use super::super::internal_message::WM_WINE_SHOWWINDOW;
const STARTF_USESHOWWINDOW: u32 = 1;
const PEB_PARAMETERS: u64 = 0x20;
const PARAMETERS_FLAGS: u64 = 0xa4;
const PARAMETERS_SHOW: u64 = 0xa8;
const ERROR_INVALID_PARAMETER: u64 = 87;
/// Broadcast handles a show refuses.
const HWND_BROADCAST: u64 = 0xffff;
const HWND_BROADCAST_FULL: u64 = 0xffff_ffff;
const SM_CXMINTRACK: u64 = 34;
const SM_CYMINTRACK: u64 = 35;
const SM_CXMINIMIZED: u64 = 57;
const SM_CYMINIMIZED: u64 = 58;
const SM_CXMAXTRACK: u64 = 59;
const SM_CYMAXTRACK: u64 = 60;
const SW_PARENTCLOSING: u64 = 1;
const SW_PARENTOPENING: u64 = 3;
/// WINDOWPOS field offsets on the 64-bit ABI.
const WINDOWPOS_CX: u64 = 24;
const WINDOWPOS_CY: u64 = 28;
const WINDOWPOS_FLAGS: u64 = 32;
const PROFILE_DPI: u32 = 96;

fn id(hwnd: u64) -> Option<WindowId> { valid_window(hwnd) }

fn with_entry<T>(f: impl FnOnce(&mut GuiEntry) -> T) -> Option<T> {
    let cur = sched::live::current().filter(|task| task.is_nt_personality())?;
    let mut entries = GUI.lock();
    let entry = entries.iter_mut().find(|entry| entry.group.ptr_eq(&Arc::downgrade(&cur.thread_group)))?;
    Some(f(entry))
}

fn with_window<T>(hwnd: u64, f: impl FnOnce(&mut ipc::win32_window::WindowManager, WindowId) -> Option<T>) -> Option<T> {
    let window = id(hwnd)?;
    with_entry(|entry| f(&mut entry.state, window)).flatten()
}

fn wrect(r: syscall::nt_compositor::Rect) -> WindowRect {
    WindowRect { left: r.x, top: r.y, right: r.x.saturating_add(r.width as i32), bottom: r.y.saturating_add(r.height as i32) }
}

fn screens() -> Vec<Screen> {
    crate::nt_compositor::monitors_current().unwrap_or_default().iter()
        .map(|m| Screen { monitor: wrect(m.monitor), work: wrect(m.workarea) }).collect()
}

fn metric(index: u64) -> i32 { crate::nt_wine_window::metrics::get(index) as i32 }

/// Read the startup words from the process parameters once, before the
/// first show or flag edit uses them. # C: O(processes); # Sleeps: usercopy
pub(crate) fn load_startup_info_for_current() {
    if with_entry(|entry| entry.startup_info_loaded).unwrap_or(true) { return; }
    let read = || -> Option<(u32, u32)> {
        let cur = sched::live::current()?;
        let parameters = uaccess::get_user_u64(cur.nt_peb().checked_add(PEB_PARAMETERS)?).ok().filter(|p| *p != 0)?;
        Some((uaccess::get_user_u32(parameters.checked_add(PARAMETERS_FLAGS)?).ok()?,
            uaccess::get_user_u32(parameters.checked_add(PARAMETERS_SHOW)?).ok()?))
    };
    let (flags, show) = read().unwrap_or((0, 0));
    let _ = with_entry(|entry| if !entry.startup_info_loaded {
        entry.startup_info_flags = flags; entry.startup_show_window = show; entry.startup_info_loaded = true;
    });
}

struct Live;

impl ShowHost for Live {
    fn style(&mut self, hwnd: u64) -> Option<u32> { with_window(hwnd, |s, w| Some(s.get(w)?.style)) }
    fn has_owner(&mut self, hwnd: u64) -> bool { with_window(hwnd, |s, w| s.window_relative(w, GW_OWNER)).is_some() }
    fn take_startup_show(&mut self) -> Option<u32> {
        load_startup_info_for_current();
        with_entry(|entry| {
            let prev = entry.startup_info_flags;
            entry.startup_info_flags &= !STARTF_USESHOWWINDOW;
            (prev & STARTF_USESHOWWINDOW != 0).then_some(entry.startup_show_window)
        }).flatten()
    }
    fn set_style_bits(&mut self, hwnd: u64, set: u32, clear: u32) -> u32 {
        with_window(hwnd, |s, w| s.set_style_bits(w, set, clear).ok()).unwrap_or(0)
    }
    fn set_visible_style(&mut self, hwnd: u64, show: bool) {
        let _ = with_window(hwnd, |s, w| s.set_style_bits(w, if show { WS_VISIBLE } else { 0 }, if show { 0 } else { WS_VISIBLE }).ok());
        let _ = bridge::publish_visibility_current(hwnd);
    }
    fn restore_max(&mut self, hwnd: u64) -> bool { with_window(hwnd, |s, w| s.placement(w)).is_some_and(|p| p.restore_max) }
    fn set_restore_max(&mut self, hwnd: u64, on: bool) { let _ = with_window(hwnd, |s, w| s.set_restore_max(w, on).ok()); }
    fn placement(&mut self, hwnd: u64) -> WindowPlacement { refreshed_placement(hwnd).unwrap_or_default() }
    fn minimized_pos(&mut self, hwnd: u64, point: (i32, i32)) -> (i32, i32) {
        let size = self.minimized_size();
        let screens = screens();
        let Some((parent, occupied, rect)) = with_window(hwnd, |s, w| {
            let rect = s.rect(w)?;
            let parent = s.get(w)?.parent;
            let siblings = s.siblings_top_first(parent);
            let occupied: Vec<WindowRect> = siblings.into_iter().filter(|c| *c != w)
                .filter(|c| s.get(*c).is_some_and(|r| r.style & (WS_VISIBLE | policy::WS_MINIMIZE) == WS_VISIBLE | policy::WS_MINIMIZE))
                .filter_map(|c| s.rect(c)).collect();
            Some((parent.and_then(|p| s.client_rect(p)), occupied, rect))
        }) else { return point; };
        let area = match parent { Some(client) => client,
            None => minmax::screen_for(rect, &screens).map_or(rect, |screen| screen.work) };
        let m = crate::nt_wine_window::metrics::minimized();
        minmax::minimized_pos(point, area, size, Arrangement { horz_gap: m.horz_gap, vert_gap: m.vert_gap, arrange: m.arrange }, &occupied)
    }
    fn minimized_size(&mut self) -> (i32, i32) { (metric(SM_CXMINIMIZED), metric(SM_CYMINIMIZED)) }
    fn min_max_info(&mut self, hwnd: u64) -> MinMaxInfo { min_max_info_for_current(hwnd).unwrap_or_default() }
    fn focus(&mut self) -> Option<u64> { with_entry(|e| e.state.focused()).flatten().map(|w| w.raw() as u64) }
    fn set_focus(&mut self, hwnd: u64) {
        let _ = dispatch(NtCall { service: syscall::nt::NtService::SetFocusWindow,
            args: syscall::SyscallArgs { a0: hwnd, a1: 0, a2: 0, a3: 0, a4: 0, a5: 0 } });
    }
    fn parent(&mut self, hwnd: u64) -> Option<u64> { with_window(hwnd, |s, w| s.get(w)?.parent).map(|p| p.raw() as u64) }
    fn window_visible(&mut self, hwnd: u64) -> bool {
        with_window(hwnd, |s, w| {
            let mut cursor = Some(w);
            while let Some(current) = cursor {
                let record = s.get(current)?;
                if record.style & WS_VISIBLE == 0 { return Some(false); }
                cursor = record.parent;
            }
            Some(true)
        }).unwrap_or(false)
    }
    fn send(&mut self, hwnd: u64, message: u32, wparam: u64, lparam: u64) -> u64 { send::send_for_current(hwnd, message, wparam, lparam) }
    fn set_window_pos(&mut self, hwnd: u64, r: WindowRect, swp: u32) {
        let _ = crate::nt_wine_window::position::set(&[hwnd, 0, r.left as u32 as u64, r.top as u32 as u64,
            r.right.wrapping_sub(r.left) as u32 as u64, r.bottom.wrapping_sub(r.top) as u32 as u64, swp as u64]);
    }
    fn win_event(&mut self, event: u32, hwnd: u64) { crate::nt_wine_window::hook_raw::kernel::notify_window_event(event, hwnd); }
    fn active(&mut self) -> Option<u64> { with_entry(|e| e.state.active_window()).flatten().map(|w| w.raw() as u64) }
    fn activate_other(&mut self, hwnd: u64) {
        let Some(next) = with_entry(|e| {
            let next = e.state.activation_successor(id(hwnd)?)?;
            e.state.compositor_focus(next, true).ok()?;
            e.foreground = e.state.active_window().is_some();
            Some(next)
        }).flatten() else { return; };
        let _ = bridge::publish_position_current(next.raw() as u64, None, true);
    }
    fn take_need_size(&mut self, hwnd: u64) -> bool { with_window(hwnd, |s, w| Some(s.take_need_size(w))).unwrap_or(false) }
    fn send_size(&mut self, hwnd: u64) { super::super::create::send_size_messages(hwnd); }
    fn is_root(&mut self, hwnd: u64) -> bool {
        with_window(hwnd, |s, w| s.ancestor(w, ipc::win32_window::GA_ROOT)).is_some_and(|root| root.raw() as u64 == hwnd)
    }
}

/// GetWindowPlacement's refresh against the window's own monitor work area.
/// # C: O(monitors + windows)
pub(crate) fn refreshed_placement(hwnd: u64) -> Option<WindowPlacement> {
    let screens = screens();
    with_window(hwnd, |s, w| {
        let rect = s.rect(w)?;
        let work = minmax::screen_for(rect, &screens).map_or(WindowRect { left: 0, top: 0, right: 0, bottom: 0 }, |screen| screen.work);
        s.refresh_placement(w, work).ok()
    })
}

/// Store the placement parts a SetWindowPlacement names; a new maximized
/// point is forgotten when the window does not need it. # C: O(monitors + windows)
pub(crate) fn store_placement_for_current(hwnd: u64, min: Option<(i32, i32)>, max: Option<(i32, i32)>, normal: Option<WindowRect>) -> bool {
    let screens = screens();
    with_window(hwnd, |s, w| {
        let mut p = s.placement(w)?;
        if let Some(min) = min { p.min_pos = min; }
        if let Some(max) = max { p.max_pos = max; }
        if let Some(normal) = normal { p.normal = normal; }
        s.set_placement(w, p).ok()?;
        if max.is_some() {
            let rect = s.rect(w)?;
            let work = minmax::screen_for(rect, &screens).map_or(WindowRect { left: 0, top: 0, right: 0, bottom: 0 }, |screen| screen.work);
            s.forget_max_pos(w, work).ok()?;
        }
        Some(())
    }).is_some()
}

/// Mark a minimized window to restore maximized. # C: O(processes + windows)
pub(crate) fn set_restore_max_for_current(hwnd: u64) { Live.set_restore_max(hwnd, true); }

/// ShowWindow from the window's own thread, or the owning thread through
/// WM_WINE_SHOWWINDOW. Answers the previous visibility BOOL.
/// # C: O(host calls) plus the sends and the position; # Sleeps: yes
pub(crate) fn show_for_current(hwnd: u64, cmd: u32) -> u64 {
    // Every ShowWindow, creation's included, passes here. An application that
    // has created its windows shows nothing until this runs, so whether it is
    // reached is the first question when no window appears.
    klog::write_raw(b"[WINDOWS-WINDOW-SHOW] hwnd=");
    klog::write_hex_u64(hwnd);
    klog::write_raw(b" command=");
    klog::write_hex_u64(cmd as u64);
    klog::write_raw(b"\n");
    if hwnd == HWND_BROADCAST || hwnd == HWND_BROADCAST_FULL { crate::nt_rtl::set_last_win32_error(ERROR_INVALID_PARAMETER); return 0; }
    let tid = sched::live::current().map_or(0, |task| task.tid as u64);
    let Some((owner, style)) = with_window(hwnd, |s, w| s.get(w).map(|r| (r.owner_tid, r.style))) else { return 0; };
    if owner == tid { return policy::show_window(&mut Live, hwnd, cmd) as u64; }
    if cmd == policy::SW_HIDE && style & WS_VISIBLE == 0 { return 0; }
    if cmd == policy::SW_SHOW && style & WS_VISIBLE != 0 { return 1; }
    u64::from(send::send_for_current(hwnd, WM_WINE_SHOWWINDOW, cmd as u64, 0) != 0)
}

/// ShowWindowAsync: the window's own thread shows now; another thread's
/// window is handed WM_WINE_SHOWWINDOW without waiting.
/// # C: as `show_for_current`
pub(crate) fn show_async_for_current(hwnd: u64, cmd: u32) -> u64 {
    if hwnd == HWND_BROADCAST || hwnd == HWND_BROADCAST_FULL { crate::nt_rtl::set_last_win32_error(ERROR_INVALID_PARAMETER); return 0; }
    let tid = sched::live::current().map_or(0, |task| task.tid as u64);
    let Some(owner) = with_window(hwnd, |s, w| s.get(w).map(|r| r.owner_tid)) else { return 0; };
    if owner == tid { return policy::show_window(&mut Live, hwnd, cmd) as u64; }
    u64::from(send::notify_current(hwnd, WM_WINE_SHOWWINDOW, cmd as u64, 0))
}

/// Creation's minimize or maximize (`policy::create_min_max`).
/// # C: as `policy::window_min_maximize`; # Sleeps: yes
pub(crate) fn create_min_max_for_current(hwnd: u64) { policy::create_min_max(&mut Live, hwnd); }

/// Set and clear style bits of a window, answering the previous style; a
/// change of WS_VISIBLE republishes the window's state to the display.
/// # C: O(processes + windows)
pub(crate) fn set_style_bits_for_current(hwnd: u64, set: u32, clear: u32) -> u32 {
    let old = Live.set_style_bits(hwnd, set, clear);
    let new = (old & !clear) | set;
    if (old ^ new) & WS_VISIBLE != 0 { let _ = bridge::publish_visibility_current(hwnd); }
    old
}

/// GetMinMaxInfo: the default, WM_GETMINMAXINFO to the window's procedure,
/// then the adaptation to its monitor. # C: O(monitors + windows) plus the send; # Sleeps: yes
pub(crate) fn min_max_info_for_current(hwnd: u64) -> Option<MinMaxInfo> {
    use crate::nt_wine_window::two_param::{adjust_window_rect, AdjustParams, Rect};
    let screens = screens();
    let (style, ex_style, window, parent_client, menu, max_pos) = with_window(hwnd, |s, w| {
        let record = s.get(w)?;
        let parent = record.parent.and_then(|p| s.client_rect(p));
        Some((record.style, record.ex_style, s.rect(w)?, parent, s.menu(w).is_some(), record.placement.max_pos))
    })?;
    let desktop = screens.iter().fold(None, |acc: Option<WindowRect>, s| Some(match acc {
        None => s.monitor,
        Some(a) => WindowRect { left: a.left.min(s.monitor.left), top: a.top.min(s.monitor.top), right: a.right.max(s.monitor.right), bottom: a.bottom.max(s.monitor.bottom) },
    })).unwrap_or(WindowRect { left: 0, top: 0, right: 0, bottom: 0 });
    let client = parent_client.unwrap_or(desktop);
    let params = AdjustParams { style: minmax::adjusted_style(style), ex_style, menu: style & policy::WS_POPUP != 0 && menu, dpi: PROFILE_DPI };
    let frame = adjust_window_rect(Rect { left: client.left, top: client.top, right: client.right, bottom: client.bottom }, params, |i| metric(i as u64));
    let inputs = MinMaxInputs { style, window, frame: WindowRect { left: frame.left, top: frame.top, right: frame.right, bottom: frame.bottom },
        min_track: (metric(SM_CXMINTRACK), metric(SM_CYMINTRACK)), max_track: (metric(SM_CXMAXTRACK), metric(SM_CYMAXTRACK)), max_pos };
    let (info, inc) = minmax::default_min_max(&inputs);
    let mut bytes = info.encode();
    let _ = call_window_proc(hwnd, WM_GETMINMAXINFO, 0, LParam::Kernel(&mut bytes), CallKind::SENT);
    let info = MinMaxInfo::decode(&bytes);
    let empty = WindowRect { left: 0, top: 0, right: 0, bottom: 0 };
    let screen = minmax::screen_for(window, &screens).unwrap_or(Screen { monitor: empty, work: empty });
    let primary = screens.first().map_or(empty, |s| s.monitor);
    Some(minmax::adapt_min_max(info, inc, minmax::maximized_rect(style, screen.monitor, screen.work), primary))
}

/// The default WM_WINDOWPOSCHANGING: clamp the WINDOWPOS at `lparam` to the
/// tracking limits unless it keeps its size. # C: as `min_max_info_for_current`; # Sleeps: yes
pub(crate) fn window_pos_changing_for_current(hwnd: u64, lparam: u64, minimized: bool) -> u64 {
    let read = |offset: u64| lparam.checked_add(offset).and_then(|at| uaccess::get_user_u32(at).ok());
    let (Some(cx), Some(cy), Some(flags)) = (read(WINDOWPOS_CX), read(WINDOWPOS_CY), read(WINDOWPOS_FLAGS)) else { return 0; };
    if flags & policy::SWP_NOSIZE != 0 { return 0; }
    let Some(info) = min_max_info_for_current(hwnd) else { return 0; };
    let (cx, cy) = minmax::clamp_track((cx as i32, cy as i32), &info, minimized);
    let _ = uaccess::put_user_u32(lparam + WINDOWPOS_CX, cx as u32);
    let _ = uaccess::put_user_u32(lparam + WINDOWPOS_CY, cy as u32);
    0
}

/// ShowOwnedPopups: tell each popup `owner` owns, bottom of the stack first,
/// that its owner is opening or closing; the popup's default procedure shows
/// or hides it. # C: O(N_windows²) plus the sends; # Sleeps: yes
pub(crate) fn show_owned_popups_for_current(owner: u64, show: bool) {
    let Some(owner) = id(owner) else { return; };
    let popups: Vec<(u64, bool, bool)> = with_entry(|e| {
        e.state.siblings_top_first(None).into_iter().rev().filter(|c| e.state.window_relative(*c, GW_OWNER) == Some(owner))
            .filter_map(|c| e.state.get(c).map(|r| (c.raw() as u64, r.needs_show_owned_popup, r.style & WS_VISIBLE != 0))).collect()
    }).unwrap_or_default();
    for (popup, needs_show, visible) in popups {
        if show { if needs_show { send::send_for_current(popup, policy::WM_SHOWWINDOW, policy::SW_SHOWNORMAL as u64, SW_PARENTOPENING); } }
        else if visible { send::send_for_current(popup, policy::WM_SHOWWINDOW, policy::SW_HIDE as u64, SW_PARENTCLOSING); }
    }
}

/// The default WM_SHOWWINDOW of an owned popup: record the hide so the
/// owner's re-show finds it, then show without activation or hide.
/// # C: as `show_for_current`
pub(crate) fn owned_popup_default_for_current(hwnd: u64, show: bool) {
    let _ = with_window(hwnd, |s, w| s.set_needs_show_owned_popup(w, !show).ok());
    let _ = show_for_current(hwnd, if show { policy::SW_SHOWNOACTIVATE } else { policy::SW_HIDE });
}
