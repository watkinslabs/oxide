use super::policy::{enable, EnableHost, EVENT_OBJECT_STATECHANGE, WM_CANCELMODE, WM_ENABLE};
use crate::nt_window_menu_session_contract::MenuCancel;
use alloc::vec::Vec;
use ipc::win32_menu::track::TrackEffect;
use ipc::win32_menu::track_loop::{LoopStep, TrackLoop};
use ipc::win32_menu::popup::TPM_POPUPMENU;
use ipc::win32_menu::{MenuItem, MenuManager};
use ipc::win32_window::EnableOutcome;

const OWNER: u64 = 7;
const CONTROL: u64 = 9;

#[derive(Debug, PartialEq, Eq)]
enum Call { Send(u64, u32, u64), Commit(u64, bool), Event(u32, u64) }

/// A window system whose windows start in `disabled`, recording every call,
/// and whose default procedure carries out WM_CANCELMODE's menu half against
/// the tracking record of the calling thread.
struct Host { calls: Vec<Call>, disabled: Vec<u64>, tracking: Option<MenuCancel>, woken: Vec<u64> }

impl Host {
    fn new(disabled: &[u64]) -> Self { Self { calls: Vec::new(), disabled: disabled.to_vec(), tracking: None, woken: Vec::new() } }
}

impl EnableHost for Host {
    fn send(&mut self, hwnd: u64, message: u32, wparam: u64, _: u64) {
        self.calls.push(Call::Send(hwnd, message, wparam));
        if message != WM_CANCELMODE { return; }
        if let Some(owner) = self.tracking.as_mut().and_then(|tracking| tracking.end_for(hwnd)) { self.woken.push(owner); }
    }
    fn commit(&mut self, hwnd: u64, enable: bool) -> Option<EnableOutcome> {
        self.calls.push(Call::Commit(hwnd, enable));
        let previously_disabled = self.disabled.contains(&hwnd);
        if enable { self.disabled.retain(|window| *window != hwnd); } else if !previously_disabled { self.disabled.push(hwnd); }
        Some(EnableOutcome { previously_disabled, changed: previously_disabled == enable, clear_focus: false })
    }
    fn win_event(&mut self, event: u32, hwnd: u64) { self.calls.push(Call::Event(event, hwnd)); }
}

#[test]
fn disabling_cancels_modes_before_the_edit_then_announces_the_transition() {
    let mut host = Host::new(&[]);
    let outcome = enable(&mut host, CONTROL, false).unwrap();
    assert!(!outcome.previously_disabled);
    assert_eq!(host.calls, alloc::vec![Call::Send(CONTROL, WM_CANCELMODE, 0), Call::Commit(CONTROL, false),
        Call::Event(EVENT_OBJECT_STATECHANGE, CONTROL), Call::Send(CONTROL, WM_ENABLE, 0)]);
}

#[test]
fn disabling_a_disabled_window_still_cancels_but_announces_nothing() {
    let mut host = Host::new(&[CONTROL]);
    assert!(enable(&mut host, CONTROL, false).unwrap().previously_disabled);
    assert_eq!(host.calls, alloc::vec![Call::Send(CONTROL, WM_CANCELMODE, 0), Call::Commit(CONTROL, false)]);
}

#[test]
fn enabling_sends_no_cancel_and_announces_only_a_transition() {
    let mut host = Host::new(&[CONTROL]);
    assert!(enable(&mut host, CONTROL, true).unwrap().previously_disabled);
    assert_eq!(host.calls, alloc::vec![Call::Commit(CONTROL, true), Call::Event(EVENT_OBJECT_STATECHANGE, CONTROL),
        Call::Send(CONTROL, WM_ENABLE, 1)]);
    host.calls.clear();
    assert!(!enable(&mut host, CONTROL, true).unwrap().previously_disabled);
    assert_eq!(host.calls, alloc::vec![Call::Commit(CONTROL, true)]);
}

/// A popup menu tracked for `OWNER`, its top menu shown in `popup_window`.
fn tracked_popup() -> (MenuManager, u32, TrackLoop) {
    let mut menus = MenuManager::new();
    let popup = menus.create_popup().unwrap();
    menus.insert(popup, 0, MenuItem { id: 100, state: 0, text: "&New".encode_utf16().collect(), submenu: None }).unwrap();
    (menus, popup.raw(), TrackLoop::new(TPM_POPUPMENU, OWNER as u32, popup.raw(), (0, 0)))
}

#[test]
fn a_modal_dialog_disabling_the_menu_owner_ends_its_tracked_menu() {
    let (mut menus, popup, mut state) = tracked_popup();
    let mut host = Host::new(&[]);
    host.tracking = Some(MenuCancel::new(OWNER));
    host.tracking.as_mut().unwrap().top_popup = 11;
    // A dialog's controls being disabled leaves the menu open.
    let _ = enable(&mut host, CONTROL, false);
    assert!(!host.tracking.as_ref().unwrap().exit);
    // The dialog disabling its owner, which tracks the menu, ends tracking.
    let _ = enable(&mut host, OWNER, false);
    assert!(host.tracking.as_ref().unwrap().exit);
    assert_eq!(host.woken, alloc::vec![OWNER]);
    // The loop sees the raised flag and unwinds: the open popups are hidden
    // and the top menu's window is retired before tracking returns.
    state.cancel();
    let steps: Vec<LoopStep> = (0..2).map(|_| state.next(&mut menus)).collect();
    assert_eq!(steps, alloc::vec![LoopStep::Effect(TrackEffect::HideSubPopups { chain: alloc::vec![] }), LoopStep::Close { menu: popup }]);
}
