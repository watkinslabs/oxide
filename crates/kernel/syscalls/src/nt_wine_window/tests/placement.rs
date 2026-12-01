use super::{codec::*, policy::{self, Owner}};
use super::Context;
use alloc::{vec, vec::Vec};
use ipc::win32_window::{WindowManager, WindowId, WindowPlacement, WindowRect, NO_POINT};
use syscall::nt_compositor::{Monitor, Rect};

const TID: u64 = 37;
const WS_CHILD: u32 = 0x4000_0000;
const WS_EX_TOOLWINDOW: u32 = 0x80;
const SW_SHOWMINIMIZED: u32 = 2;
const SW_SHOWMAXIMIZED: u32 = 3;
const SW_RESTORE: u32 = 9;
const WPF_RESTORETOMAXIMIZED: u32 = 2;
const SWP_NOSIZE: u32 = 0x0001;
const SWP_NOZORDER: u32 = 0x0004;
const SWP_NOACTIVATE: u32 = 0x0010;
/// The monitor's work area starts below a 24-pixel panel.
const WORK: WindowRect = WindowRect { left: 0, top: 24, right: 1920, bottom: 1080 };

#[derive(Debug, PartialEq, Eq)]
enum Call { Pos(WindowRect, u32), Show(u32), RestoreMax }

struct Env { windows: WindowManager, hwnd: WindowId, style: u32, ex_style: u32, monitors: Option<Vec<Monitor>>, log: Vec<Call>, invalid_parameter: bool }
impl Env {
    fn new() -> Self {
        let mut windows = WindowManager::new(); let hwnd = windows.create(TID, None, 0).unwrap();
        windows.set_rect(hwnd, WindowRect { left: 2, top: 3, right: 52, bottom: 63 }).unwrap();
        let monitor = Monitor { monitor: Rect { x: 0, y: 0, width: 1920, height: 1080 },
            workarea: Rect { x: 0, y: 24, width: 1920, height: 1056 } };
        Self { windows, hwnd, style: 0, ex_style: 0, monitors: Some(vec![monitor]), log: Vec::new(), invalid_parameter: false }
    }
    fn styled(style: u32) -> Self {
        let mut env = Self::new(); env.style = style;
        env.windows.set_window_styles(env.hwnd, style, 0).unwrap(); env
    }
    fn raw(&self) -> u64 { self.hwnd.raw() as u64 }
    fn rect(&self) -> WindowRect { self.windows.rect(self.hwnd).unwrap() }
    fn stored(&self) -> WindowPlacement { self.windows.placement(self.hwnd).unwrap() }
}
impl Owner for Env {
    fn context(&mut self, hwnd: u64) -> Option<Context> {
        let hwnd = WindowId::from_raw(u32::try_from(hwnd).ok()?)?;
        self.windows.get(hwnd)?;
        Some(Context { rect: self.windows.rect(hwnd)?, style: self.style, ex_style: self.ex_style })
    }
    fn placement(&mut self, hwnd: u64) -> Option<WindowPlacement> {
        self.windows.refresh_placement(WindowId::from_raw(hwnd as u32)?, WORK).ok()
    }
    fn store(&mut self, hwnd: u64, min: Option<(i32, i32)>, max: Option<(i32, i32)>, normal: Option<WindowRect>) -> bool {
        let id = WindowId::from_raw(hwnd as u32).unwrap();
        let mut p = self.windows.placement(id).unwrap();
        if let Some(min) = min { p.min_pos = min; }
        if let Some(max) = max { p.max_pos = max; }
        if let Some(normal) = normal { p.normal = normal; }
        self.windows.set_placement(id, p).is_ok()
    }
    fn desktop(&mut self) -> Option<Vec<Monitor>> { self.monitors.clone() }
    fn set_window_pos(&mut self, hwnd: u64, rect: WindowRect, flags: u32) {
        self.log.push(Call::Pos(rect, flags));
        if flags & SWP_NOSIZE == 0 { self.windows.set_rect(WindowId::from_raw(hwnd as u32).unwrap(), rect).unwrap(); }
    }
    fn show(&mut self, _: u64, command: u32) { self.log.push(Call::Show(command)); }
    fn iconic(&mut self, _: u64) -> bool { self.style & WS_MINIMIZE != 0 }
    fn set_restore_max(&mut self, _: u64) { self.log.push(Call::RestoreMax); }
    fn invalid_parameter(&mut self) { self.invalid_parameter = true; }
}
fn notepad(show: u32) -> Placement {
    Placement { flags: 0, show, min: (-1,-1), max: (-1,-1), normal: WindowRect { left: 100, top: 100, right: 900, bottom: 700 } }
}
fn apply(env: &mut Env, placement: Placement) -> u64 { let hwnd = env.raw(); policy::apply(env, hwnd, &placement.encode()) }
fn get(env: &mut Env) -> Placement { let hwnd = env.raw(); Placement::decode(&policy::query(env, hwnd).unwrap()).unwrap() }

#[test]
fn a_normal_window_moves_to_its_work_area_rectangle_then_shows_with_the_placement_command() {
    let mut env = Env::new();
    assert_eq!(apply(&mut env, notepad(SW_SHOWNORMAL)), 1);
    let screen = WindowRect { left: 100, top: 124, right: 900, bottom: 724 };
    assert_eq!(env.log, vec![Call::Pos(screen, SWP_NOZORDER | SWP_NOACTIVATE), Call::Show(SW_SHOWNORMAL)]);
    assert_eq!(env.stored().normal, screen);
    assert_eq!(get(&mut env).normal, notepad(1).normal, "read back in work-area coordinates");
}

#[test]
fn child_and_tool_placement_are_screen_coordinates() {
    for (style, ex_style) in [(WS_CHILD, 0), (0, WS_EX_TOOLWINDOW)] {
        let mut env = Env::new(); env.style = style; env.ex_style = ex_style;
        assert_eq!(apply(&mut env, notepad(1)), 1); assert_eq!(env.rect(), notepad(1).normal);
    }
}

#[test]
fn an_offscreen_rectangle_moves_onto_the_work_area_size_kept() {
    let mut env = Env::new(); let mut p = notepad(1);
    p.normal = WindowRect { left: 3000, top: 2000, right: 3800, bottom: 2600 };
    assert_eq!(apply(&mut env, p), 1);
    assert_eq!(env.rect(), WindowRect { left: 1120, top: 480, right: 1920, bottom: 1080 });
}

#[test]
fn a_minimized_window_moves_to_its_minimized_point_and_keeps_restore_to_maximized() {
    let mut env = Env::styled(WS_MINIMIZE);
    let p = Placement { flags: WPF_SETMINPOSITION | WPF_RESTORETOMAXIMIZED, min: (10, 20), ..notepad(SW_SHOWMINIMIZED) };
    assert_eq!(apply(&mut env, p), 1);
    assert_eq!(env.log, vec![Call::Pos(WindowRect { left: 10, top: 44, right: 10, bottom: 44 }, SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE),
        Call::Show(SW_SHOWMINIMIZED), Call::RestoreMax]);
    assert_eq!(env.stored().min_pos, (10, 44));
    assert_eq!(env.stored().normal, WindowRect { left: 100, top: 124, right: 900, bottom: 724 }, "the normal rectangle is stored, not applied");
    let mut env = Env::styled(WS_MINIMIZE);
    assert_eq!(apply(&mut env, notepad(SW_RESTORE)), 1);
    assert_eq!(env.log, vec![Call::Show(SW_RESTORE)], "no minimized point given: no move");
}

#[test]
fn a_maximized_window_moves_to_its_maximized_point() {
    let mut env = Env::styled(WS_MAXIMIZE);
    assert_eq!(apply(&mut env, Placement { max: (5, 6), ..notepad(SW_SHOWMAXIMIZED) }), 1);
    assert_eq!(env.log[0], Call::Pos(WindowRect { left: 5, top: 30, right: 5, bottom: 30 }, SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE));
}

#[test]
fn get_reports_the_state_the_style_names_and_the_recorded_points() {
    let mut env = Env::new();
    let p = get(&mut env);
    assert_eq!((p.show, p.flags, p.min, p.max), (SW_SHOWNORMAL, 0, NO_POINT, NO_POINT));
    assert_eq!(p.normal, WindowRect { left: 2, top: -21, right: 52, bottom: 39 });
    env.windows.set_window_styles(env.hwnd, WS_MAXIMIZE, 0).unwrap(); env.style = WS_MAXIMIZE;
    env.windows.set_restore_max(env.hwnd, true).unwrap();
    env.windows.set_rect(env.hwnd, WindowRect { left: 40, top: 50, right: 400, bottom: 300 }).unwrap();
    let p = get(&mut env);
    assert_eq!((p.show, p.flags, p.max), (SW_SHOWMAXIMIZED, WPF_RESTORETOMAXIMIZED, (40, 50)), "a maximized point stays in screen coordinates");
    assert_eq!(p.normal, WindowRect { left: 2, top: -21, right: 52, bottom: 39 }, "the normal rectangle is not the maximized one");
    env.windows.set_window_styles(env.hwnd, WS_MINIMIZE, 0).unwrap(); env.style = WS_MINIMIZE;
    let p = get(&mut env);
    assert_eq!((p.show, p.min), (SW_SHOWMINIMIZED, (40, 26)));
}

#[test]
fn internal_position_sets_only_the_parts_it_names() {
    let mut env = Env::new(); let hwnd = env.raw();
    policy::set_internal(&mut env, hwnd, 5, Some(WindowRect { left: 7, top: 8, right: 70, bottom: 80 }), None);
    assert_eq!(env.log, vec![Call::Pos(WindowRect { left: 7, top: 8, right: 70, bottom: 80 }, SWP_NOZORDER | SWP_NOACTIVATE), Call::Show(5)],
        "screen coordinates, not moved by the work-area origin");
    let mut env = Env::new(); let hwnd = env.raw();
    policy::set_internal(&mut env, hwnd, 5, None, Some((3, 4)));
    assert_eq!(env.log, vec![Call::Show(5)]);
    assert_eq!(env.stored().min_pos, (3, 24), "a point wholly above the work area is brought onto it");
}

#[test]
fn placement_layout_is_44_bytes_showcmd_at8_and_points_at12_and20() {
    let value = notepad(SW_SHOWNORMAL); let bytes = value.encode();
    assert_eq!(bytes.len(), 44); assert_eq!(u32::from_le_bytes(bytes[8..12].try_into().unwrap()), 1);
    assert_eq!(&bytes[12..28], &[0xff; 16]); assert_eq!(Placement::decode(&bytes), Some(value));
}

#[test]
fn invalid_structure_hwnd_and_pointer_preserve_canonical_state() {
    let mut env = Env::new(); let old = env.rect(); let hwnd = env.raw();
    let bytes = notepad(1).encode();
    for cut in 0..BYTES { assert_eq!(policy::apply(&mut env, hwnd, &bytes[..cut]), 0); }
    let mut bad = bytes; bad[0..4].copy_from_slice(&48u32.to_le_bytes()); assert_eq!(policy::apply(&mut env, hwnd, &bad), 0);
    assert_eq!(policy::apply(&mut env, u64::MAX, &bytes), 0);
    assert_eq!(policy::read_apply(&mut env, hwnd, 0, |_,_| panic!("null copied")), 0);
    assert_eq!(policy::read_apply(&mut env, hwnd, u64::MAX, |_,_| panic!("overflow copied")), 0);
    assert_eq!(policy::read_apply(&mut env, hwnd, 4096, |out,_| { out[..4].copy_from_slice(&bytes[..4]); false }), 0);
    assert_eq!(env.rect(), old); assert!(env.log.is_empty());
    assert!(env.invalid_parameter);
}

#[test]
fn get_checks_caller_length_and_returns_true_only_after_copyout() {
    let mut env = Env::new(); let hwnd = env.raw();
    for length in [0u32, 43, 45, u32::MAX] {
        assert_eq!(policy::read_query(&mut env, hwnd, 4096,
            |out,_| { out.copy_from_slice(&length.to_le_bytes()); true }, |_,_| panic!("invalid length copied")), 0);
    }
    let read = |out: &mut [u8],_: u64| { out.copy_from_slice(&(BYTES as u32).to_le_bytes()); true };
    assert_eq!(policy::read_query(&mut env, u64::MAX, 4096, read, |_,_| panic!("invalid HWND copied")), 0);
    let mut result = [0; BYTES];
    assert_eq!(policy::read_query(&mut env, hwnd, 4096, read, |address, bytes| { assert_eq!(address,4096); result.copy_from_slice(bytes); true }), 1);
    assert_eq!(Placement::decode(&result).unwrap().show, SW_SHOWNORMAL);
    assert_eq!(policy::read_query(&mut env, hwnd, 4096, read, |_,_| false), 0);
    assert_eq!(policy::read_query(&mut env, hwnd, 4096, |_,_| false, |_,_| panic!("bad pointer copied")), 0);
    assert!(env.log.is_empty());
}
