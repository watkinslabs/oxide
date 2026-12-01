use super::*;
use super::DefaultAction::*;
use crate::win32_window::styles::{WS_CHILD, WS_DISABLED, WS_MINIMIZE};

const TID: u64 = 7;

fn scene() -> (WindowManager, WindowId, WindowId) {
    let mut w = WindowManager::new();
    let top = w.create(TID, None, 0x1000).unwrap();
    let child = w.create(TID, Some(top), 0x1000).unwrap();
    w.set_window_styles(child, WS_CHILD, 0).unwrap();
    for id in [top, child] {
        w.set_rect(id, WindowRect { left: 10, top: 20, right: 110, bottom: 120 }).unwrap();
        w.set_client_rect(id, WindowRect { left: 10, top: 20, right: 110, bottom: 120 }).unwrap();
    }
    (w, top, child)
}

/// Every message the reference default procedure switches on. A message
/// whose reference answer is 0 with no side effect needs no entry.
const REFERENCE: &[u32] = &[
    0x0081, 0x0082, 0x0083, 0x0084, 0x0085, 0x0086, 0x00a1, 0x00a4, 0x0203, 0x00a3, 0x00a0, 0x02a2,
    0x0205, 0x00a5, 0x020c, 0x00ac, 0x007b, 0x0313, 0x0046, 0x0047, 0x000f, 0x0026, 0x0088, 0x000b,
    0x0010, 0x0021, 0x0006, 0x020a, 0x020e, 0x0014, 0x0027, 0x0087, 0x001f, 0x000c, 0x000e, 0x000d,
    0x0080, 0x007f, 0x0020, 0x0018, 0x0132, 0x0133, 0x0134, 0x0135, 0x0136, 0x0137, 0x0138, 0x0019,
    0x0112, 0x0201, 0x0204, 0x0207, 0x0100, 0x0104, 0x0101, 0x0105, 0x0106, 0x004d, 0x0317, 0x0319,
    0x002e, 0x002f, 0x022a, 0x022b, 0x0037, 0x0035, 0x0055, 0x0013, 0x0011, 0x0053, 0x007d, 0x0050,
    0x0051, 0x0281, 0x0282, 0x010d, 0x010f, 0x010e,
];

/// Reference messages whose answer here is still the generic 0 although the
/// reference does something. Shrinks as each is implemented; never grows.
const UNDECIDED: &[u32] = &[
    0x00a4, 0x00a3, 0x00a0, 0x02a2, 0x00ac, 0x0313, 0x0026, 0x0080, 0x007f,
    0x0201, 0x0204, 0x0207, 0x004d, 0x0317, 0x0037, 0x007d, 0x0050, 0x0051, 0x0281, 0x0282, 0x010d,
    0x010f, 0x010e,
];

/// Reference messages answered 0 with no side effect.
const PLAIN_ZERO: &[u32] = &[0x0203, 0x00a5, 0x0087];

#[test]
fn every_reference_message_is_decided_or_tracked() {
    let (w, top, _) = scene();
    let mut undecided: Vec<u32> = REFERENCE.iter().copied()
        .filter(|m| !PLAIN_ZERO.contains(m) && w.default_action(top, *m, 0, 0).is_none()).collect();
    undecided.sort_unstable();
    let mut expected = UNDECIDED.to_vec();
    expected.sort_unstable();
    assert_eq!(undecided, expected);
}

#[test]
fn fixed_answers_follow_the_reference() {
    let (mut w, top, _) = scene();
    assert_eq!(w.default_action(top, WM_NCCREATE, 0, 8), Some(Return(1)));
    assert_eq!(w.default_action(top, WM_NCCREATE, 0, 0), Some(Return(0)));
    assert_eq!(w.default_action(top, uapi::WM_QUERYOPEN, 0, 0), Some(Return(1)));
    assert_eq!(w.default_action(top, uapi::WM_QUERYENDSESSION, 0, 0), Some(Return(1)));
    assert_eq!(w.default_action(top, uapi::WM_VKEYTOITEM, 0, 0), Some(Return(-1)));
    assert_eq!(w.default_action(top, uapi::WM_CHARTOITEM, 0, 0), Some(Return(-1)));
    assert_eq!(w.default_action(top, uapi::WM_DROPOBJECT, 0, 0), Some(Return(0x454c_4946)));
    assert_eq!(w.default_action(top, uapi::WM_QUERYDROPOBJECT, 0, 0), Some(Return(0)));
    w.set_window_styles(top, 0, uapi::WS_EX_ACCEPTFILES).unwrap();
    assert_eq!(w.default_action(top, uapi::WM_QUERYDROPOBJECT, 0, 0), Some(Return(1)));
    assert_eq!(w.default_action(top, WM_NOTIFYFORMAT, 0, 3), Some(Return(NFR_UNICODE)));
    assert_eq!(w.default_action(top, 0x7fff, 0, 0), None, "an unknown message answers 0");
}

#[test]
fn forwarding_messages_reach_the_parent_only_from_a_child() {
    let (w, top, child) = scene();
    assert_eq!(w.default_action(child, WM_MOUSEWHEEL, 5, 6), Some(Send { target: top, message: WM_MOUSEWHEEL, wparam: 5, lparam: 6, answer: true }));
    assert_eq!(w.default_action(top, WM_MOUSEWHEEL, 5, 6), Some(Return(0)));
    assert_eq!(w.default_action(child, WM_CONTEXTMENU, 0, 9), Some(Send { target: top, message: WM_CONTEXTMENU, wparam: child.raw() as u64, lparam: 9, answer: false }));
    assert_eq!(w.default_action(top, WM_CONTEXTMENU, 0, 9), Some(Return(0)));
    assert_eq!(w.default_action(child, uapi::WM_HELP, 1, 2), Some(Send { target: top, message: uapi::WM_HELP, wparam: 1, lparam: 2, answer: false }));
}

#[test]
fn right_button_up_asks_for_a_context_menu_at_the_screen_point() {
    let (w, top, _) = scene();
    // Client (3,4) of a top-level whose client origin is (10,20).
    let Some(Send { target, message, wparam, lparam, answer }) = w.default_action(top, WM_RBUTTONUP, 0, 3 | (4 << 16)) else { panic!() };
    assert_eq!((target, message, wparam, answer), (top, WM_CONTEXTMENU, top.raw() as u64, false));
    assert_eq!((lparam as u16, (lparam >> 16) as u16), (13, 24));
}

#[test]
fn x_button_up_becomes_a_mouse_app_command_and_other_buttons_do_nothing() {
    let (w, top, _) = scene();
    let Some(Send { message, lparam, .. }) = w.default_action(top, uapi::WM_XBUTTONUP, 0x0002_0040, 0) else { panic!() };
    // MAKELPARAM zero-extends the 32-bit value.
    assert_eq!((message, lparam), (WM_APPCOMMAND, (0x0040u64 | ((0x8000 | 2) << 16)) as i64));
    assert_eq!(w.default_action(top, uapi::WM_XBUTTONUP, 0x0003_0000, 0), Some(Return(0)));
}

#[test]
fn system_commands_follow_the_reference_and_a_disabled_window_ignores_them() {
    let (mut w, top, _) = scene();
    assert_eq!(w.default_action(top, nc::WM_SYSCOMMAND, nc::SC_CLOSE as u64, 0), Some(Send { target: top, message: WM_CLOSE, wparam: 0, lparam: 0, answer: true }));
    assert_eq!(w.default_action(top, nc::WM_SYSCOMMAND, uapi::SC_MINIMIZE as u64, 0), Some(Show { command: uapi::SW_MINIMIZE, popups: Some(false) }));
    assert_eq!(w.default_action(top, nc::WM_SYSCOMMAND, uapi::SC_RESTORE as u64, 0), Some(Show { command: uapi::SW_RESTORE, popups: None }));
    assert_eq!(w.default_action(top, nc::WM_SYSCOMMAND, uapi::SC_SCREENSAVE as u64, 0), Some(Return(1)));
    assert_eq!(w.default_action(top, nc::WM_SYSCOMMAND, 0xf123, 0), Some(Show { command: uapi::SW_RESTORE, popups: None }), "low bits are not the command");
    w.set_window_styles(top, WS_MINIMIZE, 0).unwrap();
    assert_eq!(w.default_action(top, nc::WM_SYSCOMMAND, uapi::SC_MAXIMIZE as u64, 0), Some(Show { command: uapi::SW_MAXIMIZE, popups: Some(true) }));
    w.set_window_styles(top, WS_DISABLED, 0).unwrap();
    assert_eq!(w.default_action(top, nc::WM_SYSCOMMAND, nc::SC_CLOSE as u64, 0), Some(Return(0)));
}

#[test]
fn activation_focuses_unless_inactive_or_minimized_and_caption_state_is_recorded() {
    let (mut w, top, _) = scene();
    assert_eq!(w.default_action(top, uapi::WM_ACTIVATE, 1, 0), Some(SetFocus));
    assert_eq!(w.default_action(top, uapi::WM_ACTIVATE, 0, 0), Some(Return(0)));
    assert_eq!(w.default_action(top, WM_NCACTIVATE, 1, 0), Some(NonclientActivate { active: true }));
    assert_eq!(w.default_action(top, uapi::WM_ISACTIVEICON, 0, 0), Some(Return(0)));
    w.set_nc_active(top, true).unwrap();
    assert_eq!(w.default_action(top, uapi::WM_ISACTIVEICON, 0, 0), Some(Return(1)));
    w.set_window_styles(top, WS_MINIMIZE, 0).unwrap();
    assert_eq!(w.default_action(top, uapi::WM_ACTIVATE, 1, 0), Some(Return(0)));
}

#[test]
fn legacy_control_colour_names_its_kind_in_the_high_word() {
    let (w, top, _) = scene();
    assert_eq!(w.default_action(top, uapi::WM_CTLCOLOR, 0, 1 << 16), Some(ControlColor { message: 0x0133 }));
    assert_eq!(w.default_action(top, 0x0137, 0, 0), Some(ControlColor { message: 0x0137 }));
}

#[test]
fn window_pos_changed_reports_client_geometry_in_parent_coordinates() {
    use crate::win32_window::styles::WS_MAXIMIZE;
    let (mut w, top, child) = scene();
    w.set_client_rect(child, WindowRect { left: 12, top: 24, right: 92, bottom: 64 }).unwrap();
    let restored = crate::win32_window::SizeMessages { size_wparam: 0, size_lparam: 80 | (40 << 16), move_lparam: 12 | (24 << 16) };
    assert_eq!(w.default_action(child, 0x0047, 0, 0), Some(WindowPosChanged(restored)));
    w.set_window_styles(top, WS_MAXIMIZE, 0).unwrap();
    let Some(WindowPosChanged(maximized)) = w.default_action(top, 0x0047, 0, 0) else { panic!("decided") };
    assert_eq!((maximized.size_wparam, maximized.size_lparam), (2, 100 | (100 << 16)));
    w.set_window_styles(top, WS_MINIMIZE, 0).unwrap();
    let Some(WindowPosChanged(minimized)) = w.default_action(top, 0x0047, 0, 0) else { panic!("decided") };
    assert_eq!((minimized.size_wparam, minimized.size_lparam, minimized.move_lparam), (1, 0, 10 | (20 << 16)));
}

#[test]
fn window_pos_changed_flags_pick_move_and_size() {
    use crate::win32_window::SizeMessages;
    assert_eq!(SizeMessages::for_flags(0), (true, true));
    assert_eq!(SizeMessages::for_flags(0x1000), (false, true));
    assert_eq!(SizeMessages::for_flags(0x0800), (true, false));
    assert_eq!(SizeMessages::for_flags(0x1800), (false, false));
    assert_eq!(SizeMessages::for_flags(0x9800), (false, true));
}

#[test]
fn only_an_overlapped_window_is_owed_its_size_until_shown() {
    use crate::win32_window::styles::WS_POPUP;
    let (mut w, top, child) = scene();
    let popup = w.create(TID, None, 0x1000).unwrap();
    w.set_window_styles(popup, WS_POPUP, 0).unwrap();
    assert!(w.mark_need_size(top));
    assert!(!w.mark_need_size(child));
    assert!(!w.mark_need_size(popup));
    assert!(w.take_need_size(top));
    assert!(!w.take_need_size(top));
    assert!(!w.take_need_size(child));
}

#[test]
fn window_pos_changing_clamps_a_sizable_or_overlapped_window_only() {
    use crate::win32_window::styles::{WS_POPUP, WS_THICKFRAME};
    let (mut w, top, child) = scene();
    assert_eq!(w.default_action(top, uapi::WM_WINDOWPOSCHANGING, 0, 0), Some(WindowPosChanging { minimized: false }));
    assert_eq!(w.default_action(child, uapi::WM_WINDOWPOSCHANGING, 0, 0), Some(Return(0)), "a fixed child");
    w.set_window_styles(child, WS_CHILD | WS_THICKFRAME, 0).unwrap();
    assert_eq!(w.default_action(child, uapi::WM_WINDOWPOSCHANGING, 0, 0), Some(WindowPosChanging { minimized: false }));
    w.set_window_styles(top, WS_POPUP, 0).unwrap();
    assert_eq!(w.default_action(top, uapi::WM_WINDOWPOSCHANGING, 0, 0), Some(Return(0)), "a fixed popup");
    w.set_window_styles(top, WS_MINIMIZE, 0).unwrap();
    assert_eq!(w.default_action(top, uapi::WM_WINDOWPOSCHANGING, 0, 0), Some(WindowPosChanging { minimized: true }));
}

#[test]
fn show_window_acts_only_on_an_owners_notice_that_changes_an_owned_popups_visibility() {
    use crate::win32_window::styles::{WS_POPUP, WS_VISIBLE};
    let (mut w, top, _) = scene();
    let popup = w.create(TID, None, 0x1000).unwrap();
    w.set_window_styles(popup, WS_POPUP | WS_VISIBLE, 0).unwrap();
    assert_eq!(w.default_action(popup, uapi::WM_SHOWWINDOW, 0, 1), Some(Return(0)), "no owner");
    w.set_popup_owner(popup, Some(top)).unwrap();
    assert_eq!(w.default_action(popup, uapi::WM_SHOWWINDOW, 0, 0), Some(Return(0)), "sent by ShowWindow itself");
    assert_eq!(w.default_action(popup, uapi::WM_SHOWWINDOW, 1, 3), Some(Return(0)), "already visible");
    assert_eq!(w.default_action(popup, uapi::WM_SHOWWINDOW, 0, 1), Some(ShowOwnedPopup { show: false }));
    w.set_window_styles(popup, WS_POPUP, 0).unwrap();
    assert_eq!(w.default_action(popup, uapi::WM_SHOWWINDOW, 1, 3), Some(Return(0)), "never hidden by its owner");
    w.set_needs_show_owned_popup(popup, true).unwrap();
    assert_eq!(w.default_action(popup, uapi::WM_SHOWWINDOW, 1, 3), Some(ShowOwnedPopup { show: true }));
    assert_eq!(w.default_action(popup, uapi::WM_SHOWWINDOW, 0, 1), Some(Return(0)), "already hidden");
}
