//! Activation and focus send sequences against a recording host: every
//! notification sent, in the reference order, with its CBT offer first.
use super::flow::*;
use alloc::{vec, vec::Vec};
use crate::nt_window::internal_message::WM_WINE_SETACTIVEWINDOW;
use crate::nt_window::winproc::cbt::{CbtParam, HCBT_ACTIVATE, HCBT_SETFOCUS};
use ipc::win32_window::styles::{WS_CHILD, WS_DISABLED, WS_MINIMIZE, WS_POPUP};

const ME: u8 = 1;
const OTHER: u8 = 2;
const DESKTOP: u64 = 0xd0;
const A: u64 = 0x10;
const B: u64 = 0x20;
const C: u64 = 0x30;
const D: u64 = 0x40;
const CHILD: u64 = 0x50;
const FOREIGN: u64 = 0x60;
const IME: u64 = 0x70;

#[derive(Debug, PartialEq, Eq)]
enum Ev { Send(u64, u32, u64, u64), Notify(u64, u32, u64, u64), Event(u32, u64, i32), Cbt(i32, u64, u64),
    Broadcast(u32, u64), Post(u32, u64, u64), Display(u64) }
use Ev::*;

/// The NT client id a message carries for kernel thread key `thread`: never
/// the key itself (`31f§4`).
fn client(thread: u64) -> u64 { if thread == 0 { 0 } else { 0x1000 + thread * 4 } }

struct Win { hwnd: u64, thread: u64, style: u32, parent: u64, process: u8 }

struct Host { wins: Vec<Win>, active: u64, focus: u64, other_active: u64, fg: Option<u8>, thread: u64, log: Vec<Ev>,
    veto: Vec<i32>, activate_record: Vec<u8>, palette: u64, ime: u64, steal_on_kill: Option<u64>, message_only: Vec<u64>,
    /// Run Notepad's procedures: DefWindowProc's WM_ACTIVATE focus, the frame's
    /// WM_SETFOCUS handing the focus to its edit child.
    notepad: Option<(u64, u64)> }

impl Host {
    fn new() -> Self {
        let wins = vec![Win { hwnd: A, thread: 1, style: 0, parent: 0, process: ME }, Win { hwnd: B, thread: 1, style: 0, parent: 0, process: ME },
            Win { hwnd: C, thread: 2, style: 0, parent: 0, process: ME }, Win { hwnd: D, thread: 2, style: 0, parent: 0, process: ME },
            Win { hwnd: CHILD, thread: 1, style: WS_CHILD, parent: B, process: ME },
            Win { hwnd: FOREIGN, thread: 9, style: 0, parent: 0, process: OTHER }];
        Self { wins, active: 0, focus: 0, other_active: 0, fg: Some(ME), thread: 1, log: Vec::new(), veto: Vec::new(),
            activate_record: Vec::new(), palette: 0, ime: 0, steal_on_kill: None, message_only: Vec::new(), notepad: None }
    }
    fn win(&self, hwnd: u64) -> Option<&Win> { self.wins.iter().find(|w| w.hwnd == hwnd) }
    fn win_mut(&mut self, hwnd: u64) -> &mut Win { self.wins.iter_mut().find(|w| w.hwnd == hwnd).unwrap() }
}

impl ActivationHost for Host {
    fn active(&mut self) -> u64 { self.active }
    fn focus(&mut self) -> u64 { self.focus }
    fn foreground(&mut self) -> u64 { match self.fg { Some(ME) => self.active, Some(_) => self.other_active, None => 0 } }
    fn set_active_record(&mut self, hwnd: u64) -> Option<u64> {
        if hwnd != 0 && self.win(hwnd)?.process != ME { return None; }
        Some(core::mem::replace(&mut self.active, hwnd))
    }
    fn set_focus_record(&mut self, hwnd: u64) -> Option<u64> {
        if hwnd != 0 && self.win(hwnd)?.thread != self.thread { return None; }
        Some(core::mem::replace(&mut self.focus, hwnd))
    }
    fn set_foreground_record(&mut self, hwnd: u64, _: bool) -> Option<Foreground> {
        let target = if hwnd == DESKTOP { None } else { Some(self.win(hwnd)?.process) };
        let previous = self.foreground();
        let old = self.fg;
        self.fg = target;
        Some(Foreground { previous, send_old: previous != 0 && old != Some(ME), send_new: target != Some(ME) })
    }
    fn is_window(&mut self, hwnd: u64) -> bool { self.win(hwnd).is_some() }
    fn style(&mut self, hwnd: u64) -> u32 { self.win(hwnd).map_or(0, |w| w.style) }
    fn parent(&mut self, hwnd: u64) -> u64 { self.win(hwnd).map_or(0, |w| w.parent) }
    fn message_only(&mut self, hwnd: u64) -> bool { self.message_only.contains(&hwnd) }
    fn root(&mut self, hwnd: u64) -> u64 { let mut h = hwnd; while self.parent(h) != 0 { h = self.parent(h); } h }
    fn thread(&mut self, hwnd: u64) -> u64 { self.win(hwnd).map_or(0, |w| w.thread) }
    fn client_thread(&mut self, thread: u64) -> u64 { client(thread) }
    fn top_levels(&mut self) -> Vec<u64> { self.wins.iter().filter(|w| w.parent == 0 && w.process == ME).map(|w| w.hwnd).collect() }
    fn default_ime(&mut self, _: u64) -> u64 { self.ime }
    fn send(&mut self, hwnd: u64, message: u32, wparam: u64, lparam: u64) -> u64 {
        self.log.push(Send(hwnd, message, wparam, lparam));
        if message == WM_KILLFOCUS { if let Some(f) = self.steal_on_kill.take() { self.focus = f; } }
        if let Some((frame, edit)) = self.notepad {
            if hwnd == frame && message == WM_ACTIVATE && wparam & 0xffff != WA_INACTIVE { let _ = set_focus(self, frame); }
            if hwnd == frame && message == WM_SETFOCUS { let _ = set_focus(self, edit); }
        }
        if message == WM_QUERYNEWPALETTE { self.palette } else { 0 }
    }
    fn notify(&mut self, hwnd: u64, message: u32, wparam: u64, lparam: u64) { self.log.push(Notify(hwnd, message, wparam, lparam)); }
    fn broadcast(&mut self, message: u32, wparam: u64) { self.log.push(Broadcast(message, wparam)); }
    fn post_desktop(&mut self, message: u32, wparam: u64, lparam: u64) { self.log.push(Post(message, wparam, lparam)); }
    fn win_event(&mut self, event: u32, hwnd: u64, object_id: i32) { self.log.push(Event(event, hwnd, object_id)); }
    fn cbt(&mut self, code: i32, wparam: u64, param: CbtParam<'_>) -> bool {
        let lparam = match param {
            CbtParam::Value(value) => value,
            CbtParam::Record(record) => { self.activate_record = record.to_vec(); u64::from_le_bytes(record[8..16].try_into().unwrap()) }
            CbtParam::Create(_) => 0,
        };
        self.log.push(Cbt(code, wparam, lparam));
        self.veto.contains(&code)
    }
    fn display_activate(&mut self, hwnd: u64, _: u64) { self.log.push(Display(hwnd)); }
}

#[test]
fn activation_sends_deactivation_then_activation_then_focus_in_order() {
    let mut h = Host::new();
    h.active = A; h.focus = A;
    assert_eq!(set_active_window(&mut h, B, false, true, 0), Some(A));
    assert_eq!(h.log, vec![Cbt(HCBT_ACTIVATE, B, A), Send(A, WM_NCACTIVATE, 0, B), Send(A, WM_ACTIVATE, WA_INACTIVE, B),
        Event(EVENT_SYSTEM_FOREGROUND, B, OBJID_WINDOW), Send(B, WM_QUERYNEWPALETTE, 0, 0),
        Send(B, WM_NCACTIVATE, 1, A), Send(B, WM_ACTIVATE, WA_ACTIVE, A), Post(WM_PARENTNOTIFY, u64::from(WM_NCACTIVATE), B),
        Send(A, WM_KILLFOCUS, B, 0), Event(EVENT_OBJECT_FOCUS, B, OBJID_CLIENT), Send(B, WM_SETFOCUS, A, 0), Display(B)]);
    assert_eq!((h.active, h.focus), (B, B));
    assert_eq!(h.activate_record[..4], [0, 0, 0, 0], "fMouse");
}

#[test]
fn a_focus_already_inside_the_window_stays_and_reactivation_is_quiet() {
    let mut h = Host::new();
    h.active = A; h.focus = CHILD;
    set_active_window(&mut h, B, false, true, 0);
    assert!(!h.log.iter().any(|e| matches!(e, Send(_, WM_SETFOCUS | WM_KILLFOCUS, _, _))), "{:?}", h.log);
    h.log.clear();
    assert_eq!(set_active_window(&mut h, B, false, true, 0), Some(B));
    assert_eq!(h.log, vec![Display(B)], "the active window again: only the display hears of it");
}

#[test]
fn activateapp_goes_to_each_top_level_of_both_threads_with_the_other_threads_id() {
    let mut h = Host::new();
    h.active = A;
    set_active_window(&mut h, C, false, false, 0);
    let apps: Vec<&Ev> = h.log.iter().filter(|e| matches!(e, Send(_, WM_ACTIVATEAPP, _, _))).collect();
    assert_eq!(apps, [&Send(A, WM_ACTIVATEAPP, 0, client(2)), &Send(B, WM_ACTIVATEAPP, 0, client(2)), &Send(C, WM_ACTIVATEAPP, 1, client(1)), &Send(D, WM_ACTIVATEAPP, 1, client(1))]);
    let at = |ev: &Ev| h.log.iter().position(|e| e == ev).unwrap();
    assert!(at(&Send(A, WM_ACTIVATE, WA_INACTIVE, C)) < at(&Send(A, WM_ACTIVATEAPP, 0, client(2))));
    assert!(at(&Send(D, WM_ACTIVATEAPP, 1, client(1))) < at(&Send(C, WM_NCACTIVATE, 1, A)));
    h.log.clear();
    set_active_window(&mut h, 0, false, false, 9);
    assert!(h.log.contains(&Send(C, WM_ACTIVATEAPP, 0, client(9))), "the named thread takes activation: {:?}", h.log);
}

#[test]
fn a_cbt_veto_leaves_activation_untouched() {
    let mut h = Host::new();
    h.active = A; h.veto = vec![HCBT_ACTIVATE];
    assert_eq!(set_active_window(&mut h, B, true, true, 0), None);
    assert_eq!(h.log, vec![Cbt(HCBT_ACTIVATE, B, A)]);
    assert_eq!(h.active, A);
    assert_eq!(h.activate_record[..4], [1, 0, 0, 0], "fMouse");
}

#[test]
fn click_minimized_and_palette_shape_the_activation_messages() {
    let mut h = Host::new();
    h.active = A; h.palette = 1;
    h.win_mut(A).style = WS_MINIMIZE; h.win_mut(B).style = WS_MINIMIZE;
    set_active_window(&mut h, B, true, false, 0);
    assert!(h.log.contains(&Send(A, WM_ACTIVATE, WA_INACTIVE | ACTIVATE_MINIMIZED, B)));
    assert!(h.log.contains(&Send(B, WM_ACTIVATE, WA_CLICKACTIVE | ACTIVATE_MINIMIZED, A)));
    assert!(h.log.contains(&Broadcast(WM_PALETTEISCHANGING, B)));
}

#[test]
fn a_background_activation_draws_an_inactive_caption() {
    let mut h = Host::new();
    h.fg = Some(OTHER); h.other_active = FOREIGN;
    set_active_window(&mut h, B, false, false, 0);
    assert!(h.log.contains(&Send(B, WM_NCACTIVATE, 0, 0)));
    assert!(!h.log.iter().any(|e| matches!(e, Display(_))));
}

#[test]
fn set_focus_window_tells_the_ime_and_yields_to_a_procedure_that_moved_the_focus() {
    let mut h = Host::new();
    h.focus = A; h.ime = IME;
    assert_eq!(set_focus_window(&mut h, B), A);
    assert_eq!(h.log, vec![Send(A, WM_KILLFOCUS, B, 0), Send(IME, WM_IME_INTERNAL, IME_INTERNAL_DEACTIVATE, A),
        Send(IME, WM_IME_INTERNAL, IME_INTERNAL_ACTIVATE, B), Event(EVENT_OBJECT_FOCUS, B, OBJID_CLIENT), Send(B, WM_SETFOCUS, A, 0)]);
    h.log.clear(); h.ime = 0; h.steal_on_kill = Some(CHILD);
    assert_eq!(set_focus_window(&mut h, A), B);
    assert_eq!(h.log, vec![Send(B, WM_KILLFOCUS, A, 0)], "no WM_SETFOCUS once the focus moved elsewhere");
}

#[test]
fn set_focus_refuses_minimized_disabled_orphaned_and_message_only_chains() {
    let mut h = Host::new();
    h.active = B;
    h.win_mut(B).style = WS_DISABLED;
    assert_eq!(set_focus(&mut h, CHILD), Ok(0), "a disabled ancestor");
    h.win_mut(B).style = WS_MINIMIZE;
    assert_eq!(set_focus(&mut h, CHILD), Ok(0), "a minimized ancestor");
    h.win_mut(B).style = 0;
    h.win_mut(CHILD).parent = 0;
    assert_eq!(set_focus(&mut h, CHILD), Ok(0), "a pure child of the desktop");
    h.win_mut(CHILD).style = WS_CHILD | WS_POPUP;
    h.message_only = vec![CHILD];
    assert_eq!(set_focus(&mut h, CHILD), Ok(0), "a child of the message parent");
    assert!(h.log.is_empty(), "refusals precede the hook: {:?}", h.log);
    assert_eq!(set_focus(&mut h, 0x99), Err(ERROR_INVALID_WINDOW_HANDLE));
}

#[test]
fn set_focus_offers_the_hook_then_activates_the_top_then_moves_the_focus() {
    let mut h = Host::new();
    h.active = A; h.focus = A;
    assert_eq!(set_focus(&mut h, CHILD), Ok(A));
    assert_eq!(h.log[0], Cbt(HCBT_SETFOCUS, CHILD, A));
    assert_eq!(h.log[1], Cbt(HCBT_ACTIVATE, B, A));
    assert!(!h.log.contains(&Send(B, WM_SETFOCUS, A, 0)), "activation for SetFocus does not focus the top");
    assert_eq!(h.log[h.log.len() - 3..], [Send(A, WM_KILLFOCUS, CHILD, 0), Event(EVENT_OBJECT_FOCUS, CHILD, OBJID_CLIENT), Send(CHILD, WM_SETFOCUS, A, 0)]);
    assert_eq!((h.active, h.focus), (B, CHILD));
    h.log.clear(); h.veto = vec![HCBT_SETFOCUS];
    assert_eq!(set_focus(&mut h, A), Ok(0));
    assert_eq!(h.log, vec![Cbt(HCBT_SETFOCUS, A, CHILD)]);
    assert_eq!(set_focus(&mut h, 0), Ok(0));
    h.veto.clear(); h.log.clear();
    assert_eq!(set_focus(&mut h, 0), Ok(CHILD));
    assert_eq!(h.log, vec![Cbt(HCBT_SETFOCUS, 0, CHILD), Send(CHILD, WM_KILLFOCUS, 0, 0)]);
}

#[test]
fn set_focus_with_nothing_active_takes_the_foreground_first() {
    let mut h = Host::new();
    h.fg = None;
    assert_eq!(set_focus(&mut h, CHILD), Ok(B));
    assert_eq!(h.fg, Some(ME));
    let at = |ev: &Ev| h.log.iter().position(|e| e == ev).unwrap();
    assert!(at(&Send(B, WM_SETFOCUS, 0, 0)) < at(&Send(CHILD, WM_SETFOCUS, B, 0)), "the top takes the focus, then the child: {:?}", h.log);
}

#[test]
fn another_inputs_window_is_activated_by_its_own_thread() {
    let mut h = Host::new();
    h.active = A;
    assert!(set_foreground_window(&mut h, FOREIGN, false, false));
    assert_eq!(h.log.first(), Some(&Cbt(HCBT_ACTIVATE, 0, A)), "the caller deactivates itself");
    assert!(h.log.contains(&Send(A, WM_ACTIVATEAPP, 0, client(9))));
    assert_eq!(h.log.last(), Some(&Notify(FOREIGN, WM_WINE_SETACTIVEWINDOW, FOREIGN, 0)));
    assert_eq!((h.active, h.fg), (0, Some(OTHER)));
    h.log.clear(); h.other_active = FOREIGN;
    assert!(set_foreground_window(&mut h, B, false, false));
    assert_eq!(h.log[0], Notify(FOREIGN, WM_WINE_SETACTIVEWINDOW, 0, 1), "the old input's thread deactivates itself");
    assert_eq!(h.log[1], Cbt(HCBT_ACTIVATE, B, 0));
    assert_eq!((h.active, h.fg), (B, Some(ME)));
    assert!(!set_foreground_window(&mut h, 0x99, false, false));
}

#[test]
fn the_internal_deactivation_of_the_foreground_window_is_dropped() {
    let mut h = Host::new();
    h.active = B;
    assert_eq!(set_active_window_message(&mut h, B, 0, 2), 0);
    assert!(h.log.is_empty());
    assert_eq!(set_active_window_message(&mut h, A, 0, 2), B);
    assert_eq!(h.active, 0);
    assert_eq!(set_active_window_message(&mut h, A, A, 0), 0);
    assert_eq!(h.active, A);
}

#[test]
fn set_active_window_call_answers_a_childs_caller_and_refuses_no_window() {
    let mut h = Host::new();
    h.active = A;
    assert_eq!(set_active_window_call(&mut h, CHILD), Ok(A));
    assert!(h.log.is_empty());
    assert_eq!(set_active_window_call(&mut h, 0x99), Err(ERROR_INVALID_WINDOW_HANDLE));
    assert_eq!(set_active_window_call(&mut h, B), Ok(A));
}

#[test]
fn the_display_focus_gain_takes_the_foreground_and_its_loss_only_cancels_modes() {
    let mut h = Host::new();
    h.fg = None;
    display_focus(&mut h, B, true);
    assert_eq!((h.active, h.fg), (B, Some(ME)));
    h.log.clear();
    display_focus(&mut h, A, false);
    assert!(h.log.is_empty(), "losing the focus of a background window changes nothing");
    display_focus(&mut h, B, false);
    assert_eq!(h.log, vec![Send(B, WM_CANCELMODE, 0, 0)], "the window manager owns activation: nothing is deactivated");
    assert_eq!((h.active, h.fg), (B, Some(ME)));
}

/// Notepad's first show: SetWindowPos activation of the frame, the default
/// WM_ACTIVATE focusing the frame, the frame's WM_SETFOCUS handing the focus
/// to its edit; then the display's focus leaves and returns and the user
/// clicks. The edit keeps the focus, the frame stays active, and the display
/// is asked to activate the frame once.
#[test]
fn notepads_first_show_puts_the_focus_in_its_edit_and_a_display_focus_round_trip_keeps_it() {
    let mut h = Host::new();
    h.fg = None; h.notepad = Some((B, CHILD));
    assert!(set_foreground_window(&mut h, B, false, false));
    assert_eq!((h.active, h.focus, h.fg), (B, CHILD, Some(ME)));
    let at = |log: &[Ev], ev: &Ev| log.iter().position(|e| e == ev).unwrap();
    assert!(at(&h.log, &Send(B, WM_SETFOCUS, 0, 0)) < at(&h.log, &Send(B, WM_KILLFOCUS, CHILD, 0)));
    assert!(at(&h.log, &Send(B, WM_KILLFOCUS, CHILD, 0)) < at(&h.log, &Send(CHILD, WM_SETFOCUS, B, 0)));
    assert_eq!(h.log.iter().filter(|e| matches!(e, Display(_))).count(), 1, "{:?}", h.log);
    h.log.clear();
    display_focus(&mut h, B, false);
    display_focus(&mut h, B, true);
    assert_eq!((h.active, h.focus, h.fg), (B, CHILD, Some(ME)), "a display focus round trip leaves Windows activation alone");
    // The click's WM_MOUSEACTIVATE activates only a window that is not active.
    assert!(set_foreground_window(&mut h, B, true, false));
    assert_eq!(h.log, vec![Send(B, WM_CANCELMODE, 0, 0)], "no deactivation, no reactivation, no second display request");
}

#[test]
fn a_hidden_foreground_window_hands_the_foreground_on() {
    let mut h = Host::new();
    h.active = A;
    activate_other_window(&mut h, A, B);
    assert_eq!((h.active, h.fg), (B, Some(ME)));
    let mut h = Host::new();
    h.fg = Some(OTHER); h.other_active = FOREIGN; h.active = A;
    activate_other_window(&mut h, A, B);
    assert_eq!(h.active, 0, "a background process activates the next window and drops it again");
}
