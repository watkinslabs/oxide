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
const UNDECIDED: &[u32] = &[];

/// Reference messages answered 0 with no side effect.
const PLAIN_ZERO: &[u32] = &[0x00a5, 0x0087];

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
    assert_eq!(w.default_action(top, WM_CONTEXTMENU, 0, 9), Some(ContextSystemMenu { x: 9, y: 0, fallback: 0 }), "a top-level window tracks its own");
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

#[test]
fn double_clicks_restore_maximize_close_or_scroll_as_the_hit_names() {
    use crate::win32_window::styles::{WS_MAXIMIZE, WS_MAXIMIZEBOX};
    use super::uapi::{SC_MAXIMIZE, SC_RESTORE, WM_NCLBUTTONDBLCLK};
    use super::nc::{SC_HSCROLL, SC_VSCROLL};
    let (mut w, top, _) = scene();
    let sys = |command: u32| Some(Send { target: top, message: nc::WM_SYSCOMMAND, wparam: command as u64, lparam: 9, answer: false });
    assert_eq!(w.default_action(top, 0x0203, 0, 9), Some(Return(0)), "a client double click of a normal window");
    assert_eq!(w.default_action(top, WM_NCLBUTTONDBLCLK, 2, 9), Some(Return(0)), "no maximize box");
    assert_eq!(w.default_action(top, WM_NCLBUTTONDBLCLK, 3, 9), Some(SystemMenuClose));
    assert_eq!(w.default_action(top, WM_NCLBUTTONDBLCLK, 6, 9), sys(SC_HSCROLL + 6));
    assert_eq!(w.default_action(top, WM_NCLBUTTONDBLCLK, 7, 9), sys(SC_VSCROLL + 7));
    assert_eq!(w.default_action(top, WM_NCLBUTTONDBLCLK, 1, 9), Some(Return(0)));
    w.set_window_styles(top, WS_MAXIMIZEBOX, 0).unwrap();
    assert_eq!(w.default_action(top, WM_NCLBUTTONDBLCLK, 2, 9), sys(SC_MAXIMIZE));
    w.set_window_styles(top, WS_MAXIMIZEBOX | WS_MAXIMIZE, 0).unwrap();
    assert_eq!(w.default_action(top, WM_NCLBUTTONDBLCLK, 2, 9), sys(SC_RESTORE));
    w.set_window_styles(top, WS_MINIMIZE, 0).unwrap();
    assert_eq!(w.default_action(top, 0x0203, 0, 9), sys(SC_RESTORE), "a minimized window restores whatever was hit");
    assert_eq!(w.default_action(top, WM_NCLBUTTONDBLCLK, 3, 9), sys(SC_RESTORE));
}

#[test]
fn button_presses_reset_the_key_menu_latch_and_x_buttons_share_one_answer() {
    let (w, top, _) = scene();
    for message in [0x0201, 0x0204, 0x0207] { assert_eq!(w.default_action(top, message, 0, 0), Some(ResetKeyMenu)); }
    assert_eq!(w.default_action(top, super::uapi::WM_NCXBUTTONUP, 0x0002_0040, 0), w.default_action(top, uapi::WM_XBUTTONUP, 0x0002_0040, 0));
    assert_eq!(w.default_action(top, super::uapi::WM_PAINTICON, 0, 0), Some(Paint));
    let mut latch = nc::KeyMenuLatch::default();
    let _ = latch.key(nc::WM_SYSKEYDOWN, nc::VK_MENU, 0, false, true);
    latch.reset();
    assert_eq!(latch.key(nc::WM_SYSKEYUP, nc::VK_MENU, 0, false, false), None, "the released Alt opens nothing");
}

#[test]
fn system_menu_requests_carry_the_signed_screen_point() {
    let (w, top, child) = scene();
    let point = (0xfffe_u64 | (5 << 16)) as i64;
    assert_eq!(w.default_action(top, super::uapi::WM_POPUPSYSTEMMENU, 0, point), Some(PopupSystemMenu { x: -2, y: 5 }));
    // A top-level context menu hit-tests first; inside the window the
    // fallback is the client area.
    let inside = (15 | (25 << 16)) as i64;
    assert_eq!(w.default_action(top, WM_CONTEXTMENU, top.raw() as u64, inside), Some(ContextSystemMenu { x: 15, y: 25, fallback: 1 }));
    assert!(matches!(w.default_action(child, WM_CONTEXTMENU, 0, inside), Some(Send { .. })), "a child still asks its parent");
    use super::effects::{close_item_enabled, context_opens_system_menu};
    assert!(context_opens_system_menu(2) && context_opens_system_menu(3) && !context_opens_system_menu(1));
    assert!(close_item_enabled(0) && !close_item_enabled(1) && !close_item_enabled(2) && !close_item_enabled(u32::MAX));
}

#[test]
fn icons_answer_from_the_window_record_and_the_class_icon_answers_a_drag_query() {
    use crate::win32_window::styles::WS_CAPTION;
    use super::uapi::{WM_GETICON, WM_QUERYDRAGICON, WM_SETICON};
    let (mut w, top, _) = scene();
    assert_eq!(w.default_action(top, WM_SETICON, 1, 0x55), Some(SetIcon { kind: 1, icon: 0x55, caption: false }));
    w.set_window_styles(top, WS_CAPTION, 0).unwrap();
    assert_eq!(w.default_action(top, WM_SETICON, 0, 0x56), Some(SetIcon { kind: 0, icon: 0x56, caption: true }));
    let _ = w.set_window_icon(top, 1, 0x55);
    assert_eq!(w.default_action(top, WM_GETICON, 1, 0), Some(Return(0x55)));
    w.set_derived_window_icon(top, 0x57);
    assert_eq!(w.default_action(top, WM_GETICON, 2, 0), Some(Return(0x57)), "the derived small icon");
    assert_eq!(w.default_action(top, WM_GETICON, 0, 0), Some(Return(0)), "no class fallback");
    w.set_window_long_ptr(top, crate::win32_window::GWLP_HINSTANCE, 0x40_0000).unwrap();
    assert_eq!(w.default_action(top, WM_QUERYDRAGICON, 0, 0), Some(LoadDragIcon { instance: 0x40_0000 }));
}

#[test]
fn help_print_and_layered_restyle_follow_the_reference_conditions() {
    use crate::win32_window::styles::{WS_THICKFRAME, WS_VISIBLE};
    use super::uapi::{WM_PRINT, WM_STYLECHANGED, PRF_CHECKVISIBLE, PRF_CLIENT};
    use super::effects::{layered_frame_changed, HelpInfo, HELPINFO_WINDOW};
    let (mut w, top, _) = scene();
    assert_eq!(w.default_action(top, 0x004d, 0, 0), Some(Help));
    assert_eq!(w.default_action(top, WM_PRINT, 0, PRF_CHECKVISIBLE | PRF_CLIENT), Some(Return(0)), "hidden");
    assert_eq!(w.default_action(top, WM_PRINT, 0, PRF_CLIENT), Some(Print { flags: PRF_CLIENT }));
    w.set_window_styles(top, WS_VISIBLE, 0).unwrap();
    assert_eq!(w.default_action(top, WM_PRINT, 0, PRF_CHECKVISIBLE), Some(Print { flags: PRF_CHECKVISIBLE }));
    let gwl_style = (-16i32) as u32 as u64;
    assert_eq!(w.default_action(top, WM_STYLECHANGED, gwl_style, 0), Some(Return(0)), "not layered");
    w.set_window_styles(top, WS_VISIBLE, uapi::WS_EX_ACCEPTFILES | 0x0008_0000).unwrap();
    assert_eq!(w.default_action(top, WM_STYLECHANGED, gwl_style, 0), Some(LayeredStyleChanged));
    assert_eq!(w.default_action(top, WM_STYLECHANGED, (-20i32) as u32 as u64, 0), Some(Return(0)), "extended style");
    assert!(layered_frame_changed(0, WS_THICKFRAME) && !layered_frame_changed(WS_VISIBLE, 0));
    let bytes = HelpInfo { context_type: HELPINFO_WINDOW, ctrl_id: 7, item: 0x1234, context_id: 9, mouse: (-1, 2) }.encode();
    assert_eq!((&bytes[0..4], &bytes[4..8], &bytes[8..12]), (&40u32.to_le_bytes()[..], &1i32.to_le_bytes()[..], &7i32.to_le_bytes()[..]));
    assert_eq!((&bytes[16..24], &bytes[24..32], &bytes[32..40]), (&0x1234u64.to_le_bytes()[..], &9u64.to_le_bytes()[..], &[0xff, 0xff, 0xff, 0xff, 2, 0, 0, 0][..]));
}

#[test]
fn input_language_and_ime_messages_reach_their_owners() {
    use super::uapi::{WM_INPUTLANGCHANGE, WM_INPUTLANGCHANGEREQUEST};
    let (mut w, top, _) = scene();
    assert_eq!(w.default_action(top, WM_INPUTLANGCHANGEREQUEST, 1, 0x0409_0409), Some(ActivateLayout(0x0409_0409)));
    assert_eq!(w.default_action(top, WM_INPUTLANGCHANGE, 0, 0x0409_0409), Some(InputLangChange));
    for message in [0x0281, 0x0282, 0x010d, 0x010e, 0x010f] { assert_eq!(w.default_action(top, message, 0, 0), Some(ForwardToIme)); }
    w.record_keyboard_layout(TID, 0x0407_0407);
    assert_eq!(w.keyboard_layout(TID), 0x0407_0407);
    let message_free = w.peek_for_thread(TID, crate::win32_window::MessageFilter { hwnd: None, first: 0, last: 0 }, false);
    assert!(message_free.is_none(), "recording a reported layout posts nothing");
}

#[test]
fn a_nonclient_right_press_waits_only_over_the_caption_or_system_menu_box() {
    let (w, top, _) = scene();
    const HTCLIENT: u64 = 1;
    const HTCAPTION: u64 = 2;
    const HTSYSMENU: u64 = 3;
    const HTVSCROLL: u64 = 7;
    assert_eq!(w.default_action(top, uapi::WM_NCRBUTTONDOWN, HTCAPTION, 0), Some(NcRightPress { hit: 2 }));
    assert_eq!(w.default_action(top, uapi::WM_NCRBUTTONDOWN, HTSYSMENU, 0), Some(NcRightPress { hit: 3 }));
    for other in [HTCLIENT, HTVSCROLL, 0] {
        assert_eq!(w.default_action(top, uapi::WM_NCRBUTTONDOWN, other, 0), Some(Return(0)));
    }
    // The hit test is a 32-bit int: high bits of the parameter are not part of it.
    assert_eq!(w.default_action(top, uapi::WM_NCRBUTTONDOWN, (1 << 32) | HTCAPTION, 0), Some(NcRightPress { hit: 2 }));
}

#[test]
fn a_nonclient_right_press_sends_its_context_menu_only_from_a_release_over_the_caption() {
    use super::effects::{right_press_context, right_press_released, RightPressEnd::*, NC_RIGHT_PRESS_FILTER};
    assert_eq!(NC_RIGHT_PRESS_FILTER, (0x0200, 0x020e));
    assert!(right_press_released(0x0205));
    for other in [0x0200, 0x0204, 0x0202, 0x00a5] { assert!(!right_press_released(other)); }
    assert_eq!(right_press_context(2, Released { hit: 3, point: (-4, 9) }), Some((-4, 9)));
    assert_eq!(right_press_context(3, Released { hit: 2, point: (1, 2) }), Some((1, 2)));
    assert_eq!(right_press_context(2, Released { hit: 1, point: (1, 2) }), None, "released over the client area");
    assert_eq!(right_press_context(2, Released { hit: 0, point: (1, 2) }), None, "released outside the window");
    assert_eq!(right_press_context(2, Quit { point: (5, 6) }), Some((5, 6)), "a quit keeps the press's own hit");
    assert_eq!(right_press_context(2, Interrupted), None);
}
