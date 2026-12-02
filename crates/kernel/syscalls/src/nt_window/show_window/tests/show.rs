use super::minmax::MinMaxInfo;
use super::policy::*;
use alloc::{vec, vec::Vec};
use ipc::win32_window::{WindowId, WindowManager, WindowPlacement, WindowRect};

const TID: u64 = 7;
const OVERLAPPED: u32 = 0x00cf_0000;
const WORK: WindowRect = WindowRect { left: 0, top: 0, right: 1024, bottom: 740 };
const NORMAL: WindowRect = WindowRect { left: 100, top: 100, right: 500, bottom: 400 };
/// What the window's procedure answers to WM_GETMINMAXINFO.
const MAXIMIZED: MinMaxInfo = MinMaxInfo { reserved: (0, 0), max_size: (1032, 748), max_position: (-4, -4),
    min_track: (112, 27), max_track: (1036, 780) };

#[derive(Debug, PartialEq, Eq)]
enum Call { Send(u32, u64), Pos(WindowRect, u32), Event(u32), ActivateOther, Size, Focus(u64), MinMax }

struct Host { w: WindowManager, log: Vec<Call>, query_open: u64, startup: Option<u32>, focus: Option<u64>, active: Option<u64>,
    /// HCBT_MINMAX offers, and whether the CBT hook vetoes them.
    cbt: Vec<(u64, u32)>, cbt_veto: bool }

impl Host {
    fn new() -> Self { Self { w: WindowManager::new(), log: Vec::new(), query_open: 1, startup: None, focus: None, active: None, cbt: Vec::new(), cbt_veto: false } }
    fn window(&mut self, parent: Option<WindowId>, style: u32) -> u64 {
        let id = self.w.create(TID, parent, 0x1000).unwrap();
        self.w.set_window_styles(id, style, 0).unwrap();
        self.w.set_rect(id, NORMAL).unwrap();
        id.raw() as u64
    }
    fn id(hwnd: u64) -> WindowId { WindowId::from_raw(hwnd as u32).unwrap() }
    fn style_of(&self, hwnd: u64) -> u32 { self.w.get(Self::id(hwnd)).unwrap().style }
    fn rect_of(&self, hwnd: u64) -> WindowRect { self.w.rect(Self::id(hwnd)).unwrap() }
}

impl ShowHost for Host {
    fn style(&mut self, hwnd: u64) -> Option<u32> { Some(self.w.get(Self::id(hwnd))?.style) }
    fn has_owner(&mut self, hwnd: u64) -> bool { self.w.get(Self::id(hwnd)).unwrap().owner.is_some() }
    fn take_startup_show(&mut self) -> Option<u32> { self.startup.take() }
    fn set_style_bits(&mut self, hwnd: u64, set: u32, clear: u32) -> u32 { self.w.set_style_bits(Self::id(hwnd), set, clear).unwrap() }
    fn set_visible_style(&mut self, hwnd: u64, show: bool) {
        let _ = self.w.set_style_bits(Self::id(hwnd), if show { WS_VISIBLE } else { 0 }, if show { 0 } else { WS_VISIBLE });
    }
    fn restore_max(&mut self, hwnd: u64) -> bool { self.w.placement(Self::id(hwnd)).unwrap().restore_max }
    fn set_restore_max(&mut self, hwnd: u64, on: bool) { self.w.set_restore_max(Self::id(hwnd), on).unwrap(); }
    fn placement(&mut self, hwnd: u64) -> WindowPlacement { self.w.refresh_placement(Self::id(hwnd), WORK).unwrap() }
    fn minimized_pos(&mut self, _: u64, point: (i32, i32)) -> (i32, i32) { if point == ipc::win32_window::NO_POINT { (0, 716) } else { point } }
    fn minimized_size(&mut self) -> (i32, i32) { (160, 24) }
    fn min_max_info(&mut self, _: u64) -> MinMaxInfo { self.log.push(Call::MinMax); MAXIMIZED }
    fn focus(&mut self) -> Option<u64> { self.focus }
    fn set_focus(&mut self, hwnd: u64) { self.focus = (hwnd != 0).then_some(hwnd); self.log.push(Call::Focus(hwnd)); }
    fn parent(&mut self, hwnd: u64) -> Option<u64> { self.w.get(Self::id(hwnd))?.parent.map(|p| p.raw() as u64) }
    fn window_visible(&mut self, hwnd: u64) -> bool { self.style_of(hwnd) & WS_VISIBLE != 0 }
    fn send(&mut self, _: u64, message: u32, wparam: u64, _: u64) -> u64 {
        self.log.push(Call::Send(message, wparam));
        if message == WM_QUERYOPEN { self.query_open } else { 0 }
    }
    fn set_window_pos(&mut self, hwnd: u64, rect: WindowRect, swp: u32) {
        self.log.push(Call::Pos(rect, swp));
        let id = Self::id(hwnd);
        let old = self.w.rect(id).unwrap();
        let (x, y) = if swp & SWP_NOMOVE != 0 { (old.left, old.top) } else { (rect.left, rect.top) };
        let (cx, cy) = if swp & SWP_NOSIZE != 0 { (old.right - old.left, old.bottom - old.top) } else { (rect.right - rect.left, rect.bottom - rect.top) };
        self.w.set_rect(id, WindowRect { left: x, top: y, right: x + cx, bottom: y + cy }).unwrap();
        if swp & SWP_SHOWWINDOW != 0 { self.w.set_style_bits(id, WS_VISIBLE, 0).unwrap(); }
        if swp & SWP_HIDEWINDOW != 0 { self.w.set_style_bits(id, 0, WS_VISIBLE).unwrap(); }
    }
    fn win_event(&mut self, event: u32, _: u64) { self.log.push(Call::Event(event)); }
    fn active(&mut self) -> Option<u64> { self.active }
    fn activate_other(&mut self, _: u64) { self.log.push(Call::ActivateOther); }
    fn take_need_size(&mut self, hwnd: u64) -> bool { self.w.take_need_size(Self::id(hwnd)) }
    fn send_size(&mut self, _: u64) { self.log.push(Call::Size); }
    fn is_root(&mut self, hwnd: u64) -> bool { self.w.get(Self::id(hwnd)).unwrap().parent.is_none() }
    fn cbt_minmax(&mut self, hwnd: u64, cmd: u32) -> bool { self.cbt.push((hwnd, cmd)); self.cbt_veto }
}

const MAX_RECT: WindowRect = WindowRect { left: -4, top: -4, right: 1028, bottom: 744 };
const PARKED: WindowRect = WindowRect { left: ICONIC_PARK, top: ICONIC_PARK, right: ICONIC_PARK + 160, bottom: ICONIC_PARK + 24 };

#[test]
fn show_sends_wm_showwindow_then_positions_with_show_and_no_move_or_size() {
    let mut h = Host::new();
    let hwnd = h.window(None, OVERLAPPED);
    assert!(!show_window(&mut h, hwnd, SW_SHOW));
    assert_eq!(h.log, vec![Call::Send(WM_SHOWWINDOW, 1), Call::Pos(WindowRect { left: 0, top: 0, right: 0, bottom: 0 }, SWP_SHOWWINDOW | SWP_NOSIZE | SWP_NOMOVE)]);
    h.log.clear();
    assert!(show_window(&mut h, hwnd, SW_SHOW), "already visible: nothing to do");
    assert!(h.log.is_empty());
    assert!(show_window(&mut h, hwnd, SW_SHOWNA));
    assert_eq!(h.log[0], Call::Send(WM_SHOWWINDOW, 1), "SW_SHOWNA notifies even a visible window");
    assert_eq!(h.log[1], Call::Pos(WindowRect { left: 0, top: 0, right: 0, bottom: 0 }, SWP_NOACTIVATE | SWP_SHOWWINDOW | SWP_NOSIZE | SWP_NOMOVE));
    h.log.clear();
    assert!(show_window(&mut h, hwnd, 12), "an unknown command does nothing");
    assert!(h.log.is_empty());
}

#[test]
fn a_child_never_activates_or_reorders_on_a_plain_show() {
    let mut h = Host::new();
    let parent = h.window(None, OVERLAPPED | WS_VISIBLE);
    let child = h.window(Some(Host::id(parent)), WS_CHILD);
    show_window(&mut h, child, SW_SHOWNORMAL);
    assert_eq!(h.log[1], Call::Pos(WindowRect { left: 0, top: 0, right: 0, bottom: 0 },
        SWP_SHOWWINDOW | SWP_NOSIZE | SWP_NOMOVE | SWP_NOACTIVATE | SWP_NOZORDER));
}

#[test]
fn a_child_of_a_hidden_parent_only_toggles_its_style() {
    let mut h = Host::new();
    let parent = h.window(None, OVERLAPPED);
    let child = h.window(Some(Host::id(parent)), WS_CHILD);
    assert!(!show_window(&mut h, child, SW_SHOW));
    assert_eq!(h.log, vec![Call::Send(WM_SHOWWINDOW, 1)]);
    assert_ne!(h.style_of(child) & WS_VISIBLE, 0);
}

#[test]
fn hide_hands_activation_and_focus_on() {
    let mut h = Host::new();
    let hwnd = h.window(None, OVERLAPPED | WS_VISIBLE);
    h.active = Some(hwnd); h.focus = Some(hwnd);
    assert!(show_window(&mut h, hwnd, SW_HIDE));
    assert_eq!(h.log, vec![Call::Send(WM_SHOWWINDOW, 0), Call::Pos(WindowRect { left: 0, top: 0, right: 0, bottom: 0 }, SWP_HIDEWINDOW | SWP_NOSIZE | SWP_NOMOVE),
        Call::ActivateOther, Call::Focus(0)]);
    h.log.clear();
    assert!(!show_window(&mut h, hwnd, SW_HIDE), "hiding a hidden window does nothing");
    assert!(h.log.is_empty());
}

#[test]
fn minimize_parks_the_window_with_a_state_change_and_no_showwindow_message() {
    let mut h = Host::new();
    let hwnd = h.window(None, OVERLAPPED | WS_VISIBLE);
    h.focus = Some(hwnd);
    assert!(show_window(&mut h, hwnd, SW_MINIMIZE));
    let swp = SWP_NOACTIVATE | SWP_NOZORDER | SWP_SHOWWINDOW | SWP_FRAMECHANGED | SWP_STATECHANGED | SWP_NOCOPYBITS;
    assert_eq!(h.log, vec![Call::Focus(0), Call::Pos(PARKED, swp), Call::Event(EVENT_SYSTEM_MINIMIZESTART)]);
    assert_eq!(h.style_of(hwnd) & (WS_MINIMIZE | WS_MAXIMIZE), WS_MINIMIZE);
    assert_eq!(h.rect_of(hwnd), PARKED);
    h.log.clear();
    assert!(show_window(&mut h, hwnd, SW_SHOWMINNOACTIVE), "minimizing a visible minimized window stops after the state step");
    assert!(h.log.is_empty());
}

#[test]
fn restore_from_minimized_asks_query_open_returns_to_the_normal_rectangle_and_activates() {
    let mut h = Host::new();
    let hwnd = h.window(None, OVERLAPPED | WS_VISIBLE);
    show_window(&mut h, hwnd, SW_MINIMIZE);
    h.log.clear();
    assert!(show_window(&mut h, hwnd, SW_RESTORE));
    assert_eq!(h.log, vec![Call::Send(WM_QUERYOPEN, 0), Call::Pos(NORMAL, SWP_FRAMECHANGED | SWP_NOCOPYBITS | SWP_STATECHANGED),
        Call::Event(EVENT_SYSTEM_MINIMIZEEND), Call::Focus(hwnd), Call::Send(WM_ACTIVATE, WA_ACTIVE)]);
    assert_eq!(h.style_of(hwnd) & (WS_MINIMIZE | WS_MAXIMIZE), 0);
    assert_eq!(h.rect_of(hwnd), NORMAL);
}

#[test]
fn a_refused_query_open_keeps_the_window_minimized() {
    let mut h = Host::new();
    let hwnd = h.window(None, OVERLAPPED | WS_VISIBLE);
    show_window(&mut h, hwnd, SW_MINIMIZE);
    h.query_open = 0; h.log.clear();
    show_window(&mut h, hwnd, SW_RESTORE);
    assert_eq!(h.log[0], Call::Send(WM_QUERYOPEN, 0));
    assert_eq!(h.log[1], Call::Pos(WindowRect { left: 0, top: 0, right: 0, bottom: 0 }, SWP_FRAMECHANGED | SWP_NOSIZE | SWP_NOMOVE));
    assert_ne!(h.style_of(hwnd) & WS_MINIMIZE, 0);
}

#[test]
fn maximize_takes_the_minmaxinfo_rectangle_and_a_minimized_maximized_window_restores_maximized() {
    let mut h = Host::new();
    let hwnd = h.window(None, OVERLAPPED);
    assert!(!show_window(&mut h, hwnd, SW_SHOWMAXIMIZED));
    assert_eq!(h.log, vec![Call::MinMax, Call::Pos(MAX_RECT, SWP_SHOWWINDOW | SWP_FRAMECHANGED | SWP_STATECHANGED)],
        "SW_SHOWMAXIMIZED sends no WM_SHOWWINDOW");
    assert_eq!(h.style_of(hwnd) & (WS_MINIMIZE | WS_MAXIMIZE | WS_VISIBLE), WS_MAXIMIZE | WS_VISIBLE);
    show_window(&mut h, hwnd, SW_MINIMIZE);
    assert!(h.w.placement(Host::id(hwnd)).unwrap().restore_max);
    h.log.clear();
    show_window(&mut h, hwnd, SW_RESTORE);
    assert_eq!(h.log[..3], [Call::Send(WM_QUERYOPEN, 0), Call::MinMax, Call::Pos(MAX_RECT, SWP_FRAMECHANGED | SWP_NOCOPYBITS | SWP_STATECHANGED)]);
    assert_eq!(h.style_of(hwnd) & (WS_MINIMIZE | WS_MAXIMIZE), WS_MAXIMIZE);
    h.log.clear();
    show_window(&mut h, hwnd, SW_SHOWNORMAL);
    assert_eq!(h.log, vec![Call::Pos(NORMAL, SWP_FRAMECHANGED | SWP_STATECHANGED)], "restored from maximized to the normal rectangle");
    assert_eq!(h.rect_of(hwnd), NORMAL);
}

#[test]
fn show_no_activate_forgets_restore_to_maximized() {
    let mut h = Host::new();
    let hwnd = h.window(None, OVERLAPPED | WS_VISIBLE);
    show_window(&mut h, hwnd, SW_MAXIMIZE);
    show_window(&mut h, hwnd, SW_MINIMIZE);
    show_window(&mut h, hwnd, SW_SHOWNOACTIVATE);
    assert_eq!(h.style_of(hwnd) & (WS_MINIMIZE | WS_MAXIMIZE), 0);
    assert_eq!(h.rect_of(hwnd), NORMAL);
}

#[test]
fn the_startup_command_replaces_the_first_plain_show_of_an_unowned_top_level_window() {
    let mut h = Host::new();
    h.startup = Some(SW_SHOWMINNOACTIVE);
    let parent = h.window(None, OVERLAPPED | WS_VISIBLE);
    let child = h.window(Some(Host::id(parent)), WS_CHILD);
    show_window(&mut h, child, SW_SHOW);
    assert_eq!(h.startup, Some(SW_SHOWMINNOACTIVE), "a child does not consume it");
    let hwnd = h.window(None, OVERLAPPED);
    show_window(&mut h, hwnd, SW_SHOWNORMAL);
    assert_ne!(h.style_of(hwnd) & WS_MINIMIZE, 0);
    assert_eq!(h.startup, None, "consumed once");
    let other = h.window(None, OVERLAPPED);
    show_window(&mut h, other, SW_SHOWNORMAL);
    assert_eq!(h.style_of(other) & WS_MINIMIZE, 0);
}

#[test]
fn a_window_owed_its_size_is_told_after_its_first_show_only() {
    let mut h = Host::new();
    let hwnd = h.window(None, OVERLAPPED);
    assert!(h.w.mark_need_size(Host::id(hwnd)));
    show_window(&mut h, hwnd, SW_SHOW);
    assert_eq!(h.log.last(), Some(&Call::Size));
    show_window(&mut h, hwnd, SW_HIDE);
    h.log.clear();
    show_window(&mut h, hwnd, SW_SHOW);
    assert!(!h.log.contains(&Call::Size));
}

#[test]
fn creation_maximizes_a_window_created_maximized_without_activation() {
    let mut h = Host::new();
    let hwnd = h.window(None, OVERLAPPED | WS_MAXIMIZE);
    create_min_max(&mut h, hwnd);
    assert_eq!(h.log, vec![Call::MinMax, Call::Pos(MAX_RECT, SWP_STATECHANGED | SWP_FRAMECHANGED | SWP_NOACTIVATE)]);
    assert_eq!(h.style_of(hwnd) & WS_MAXIMIZE, WS_MAXIMIZE);
    let plain = h.window(None, OVERLAPPED);
    h.log.clear();
    create_min_max(&mut h, plain);
    assert!(h.log.is_empty());
}

#[test]
fn minimizing_a_hidden_window_shows_it_with_a_state_change_and_no_showwindow_message() {
    let mut h = Host::new();
    let hwnd = h.window(None, OVERLAPPED);
    assert!(!show_window(&mut h, hwnd, SW_SHOWMINIMIZED));
    assert!(!h.log.iter().any(|c| matches!(c, Call::Send(WM_SHOWWINDOW, _))), "a state change carries the show");
    assert_ne!(h.style_of(hwnd) & WS_VISIBLE, 0);
}

#[test]
fn the_cbt_hook_is_offered_every_min_max_and_its_veto_changes_nothing() {
    let mut h = Host::new();
    let hwnd = h.window(None, OVERLAPPED | WS_VISIBLE);
    h.cbt_veto = true;
    let mut rect = NORMAL;
    assert_eq!(window_min_maximize(&mut h, hwnd, SW_MAXIMIZE, &mut rect), SWP_NOSIZE | SWP_NOMOVE);
    assert_eq!(h.cbt, vec![(hwnd, SW_MAXIMIZE)]);
    assert_eq!(h.style_of(hwnd) & (WS_MAXIMIZE | WS_MINIMIZE), 0, "a vetoed maximize leaves the style");
    assert!(h.log.is_empty(), "no WM_GETMINMAXINFO after a veto: {:?}", h.log);
    assert_eq!(rect, NORMAL);
    h.cbt_veto = false;
    window_min_maximize(&mut h, hwnd, SW_MINIMIZE, &mut rect);
    assert_eq!(h.cbt[1], (hwnd, SW_MINIMIZE));
    assert_ne!(h.style_of(hwnd) & WS_MINIMIZE, 0);
}
