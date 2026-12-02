// The default procedure's effects that enter a menu loop, call back into the
// client, build a record for a send or walk the window's children. The
// decisions they act on are the window manager's (`DefaultAction`).
use super::*;
use super::def_window_proc::with_entry;
use ipc::win32_menu::MenuId;
use ipc::win32_window::def_proc::effects::*;
use ipc::win32_window::def_proc::uapi::{WM_ERASEBKGND, WM_INPUTLANGCHANGE, WM_PRINT, WM_PRINTCLIENT, PRF_CHILDREN,
    PRF_CLIENT, PRF_ERASEBKGND, PRF_NONCLIENT};
use ipc::win32_window::nonclient_menu::{SC_CLOSE, WM_SYSCOMMAND};
use ipc::win32_window::{WindowId, GWLP_ID};

/// `TPM_LEFTBUTTON | TPM_RIGHTBUTTON`: either button chooses.
const TPM_EITHER_BUTTON: u32 = 0x0002;
const MF_BYCOMMAND: u32 = 0;

/// A double click on the system-menu box closes the window unless the system
/// menu's close item forbids it. # C: O(N_menus) plus the send; # Sleeps: yes
pub(super) fn system_menu_close(hwnd: u64, lparam: i64) {
    let popup = menu_raw::get_system_menu(hwnd, false);
    let state = u32::try_from(popup).ok().and_then(MenuId::from_raw)
        .and_then(|menu| with_entry(|entry| entry.menus.item_state(menu, SC_CLOSE, MF_BYCOMMAND))).unwrap_or(u32::MAX);
    if close_item_enabled(state) { let _ = send::send_for_current(hwnd, WM_SYSCOMMAND, SC_CLOSE as u64, lparam as u64); }
}

/// Track the window's system menu at a screen point. # C: O(N_messages * N_items); # Sleeps: yes
pub(super) fn popup_system_menu(hwnd: u64, x: i32, y: i32) {
    let popup = menu_raw::get_system_menu(hwnd, false);
    let _ = menu_raw::track_popup_at(popup, TPM_EITHER_BUTTON, x, y, hwnd);
}

/// A top-level WM_CONTEXTMENU over the caption or system-menu box opens the
/// system menu there. The hit test is WM_NCHITTEST's own default.
/// # C: O(N_messages * N_items); # Sleeps: yes
pub(super) fn context_system_menu(hwnd: u64, x: i32, y: i32, fallback: i64, lparam: i64) {
    let hit = menu_raw::bar::hit_test_for_current(hwnd, lparam).map_or(fallback, i64::from);
    if context_opens_system_menu(hit) { popup_system_menu(hwnd, x, y); }
}

/// WM_NCRBUTTONDOWN over the caption or the system-menu box: hold the
/// capture until the right button comes up, then send WM_CONTEXTMENU if the
/// release is over one of the two as well. The wait takes its messages
/// through the one modal retrieval, over the mouse range only, offered to the
/// MSGF_MAX message filter; the release point is the screen point of the
/// capture's client point, hit-tested by the default nonclient hit test
/// itself, not by a WM_NCHITTEST send.
/// # C: O(N_messages * N_windows) plus the send; # Sleeps: yes
pub(super) fn nc_right_press(hwnd: u64, window: WindowId, press_hit: i64) {
    let (first, last) = NC_RIGHT_PRESS_FILTER;
    let filter = ipc::win32_window::MessageFilter { hwnd: None, first, last };
    let _ = user_input::set_capture_for_current(hwnd, 0);
    let end = loop {
        let filtered = message_queue::modal_live::next_message(filter, Some(crate::nt_wine_window::msg_filter::MSGF_MAX));
        let Some(message) = filtered else { break RightPressEnd::Interrupted; };
        if message.message == ipc::win32_window::WM_QUIT {
            break RightPressEnd::Quit { point: user_input::cursor_pos_for_current().unwrap_or((0, 0)) };
        }
        if right_press_released(message.message) {
            // The retrieval hands the capture's client point; the release is
            // judged at its screen point, as the message's own point is.
            let lparam = message.lparam;
            let client = (lparam as u64 as u16 as i16 as i32, (lparam as u64 >> 16) as u16 as i16 as i32);
            let point = message.hwnd.and_then(|target| with_entry(|entry| entry.state.client_origin_screen(target)).flatten())
                .map_or(client, |(x, y, mirrored)| (if mirrored { x - client.0 } else { x + client.0 }, y + client.1));
            let screen = (point.0 as u16 as i64) | ((point.1 as u16 as i64) << 16);
            break RightPressEnd::Released { hit: default_hit_test(hwnd, window, screen), point };
        }
    };
    let _ = user_input::release_capture_for_current();
    if let Some((x, y)) = right_press_context(press_hit, end) {
        let lparam = (x as u16 as u64) | ((y as u16 as u64) << 16);
        let _ = send::send_for_current(hwnd, ipc::win32_window::hardware::WM_CONTEXTMENU, hwnd, lparam);
    }
}

/// The default nonclient hit test at a screen point: the menu bar band
/// first, then the window manager's frame and scroll-bar test, as the
/// default WM_NCHITTEST answers. # C: O(N_windows + N_items)
fn default_hit_test(hwnd: u64, window: WindowId, lparam: i64) -> i64 {
    let fallback = with_entry(|entry| entry.state.client_hit(window, lparam)).unwrap_or(0);
    menu_raw::bar::hit_test_for_current(hwnd, lparam).map_or(fallback, i64::from)
}

/// WM_SETICON: install the icon, hand a top level's icons to the display,
/// then repaint a captioned frame.
/// # C: O(N_windows) plus the copy callback and the paint; # Sleeps: yes
pub(super) fn set_icon(hwnd: u64, kind: u64, icon: u64, caption: bool) -> u64 {
    let previous = user_input::set_window_icon_for_current(hwnd, kind, icon).unwrap_or(0);
    super::icon_display::installed_current(hwnd);
    if caption { let _ = nonclient_frame::nc_paint_for_current(hwnd); let _ = menu_raw::bar::nc_paint_for_current(hwnd); }
    previous
}

/// WM_QUERYDRAGICON without a class icon: the instance's first icon resource,
/// else the stock application icon. # C: O(resources) callbacks; # Sleeps: yes
pub(super) fn load_drag_icon(instance: u64) -> u64 {
    let flags = LR_SHARED | LR_DEFAULTSIZE;
    DRAG_ICON_RESOURCES.map(|name| user_input::load_image_for_current(instance, name, IMAGE_ICON, (0, 0), flags))
        .find(|icon| *icon != 0)
        .unwrap_or_else(|| user_input::load_image_for_current(0, IDI_APPLICATION, IMAGE_ICON, (0, 0), flags))
}

/// WM_KEYF1: send WM_HELP naming the active menu's item under the cursor, or
/// else the window itself. # C: O(N_windows + N_items) plus the send; # Sleeps: yes
pub(super) fn help(window: WindowId, hwnd: u64) {
    let mouse = user_input::cursor_pos_for_current().unwrap_or((0, 0));
    let info = match menu_raw::top_popup_window() {
        // The active menu is named by its top popup window, which the item
        // and context queries are asked about in its place.
        Some(popup) => HelpInfo { context_type: HELPINFO_MENUITEM, item: popup, mouse,
            ctrl_id: menu_raw::menu_item_from_point(hwnd, popup, mouse.0, mouse.1) as i32,
            context_id: u64::from(menu_raw::context_help_id(popup)) },
        None => HelpInfo { context_type: HELPINFO_WINDOW, item: hwnd, mouse,
            ctrl_id: with_entry(|entry| entry.state.get_window_long_ptr(window, GWLP_ID).unwrap_or(0)).unwrap_or(0) as i32,
            context_id: u64::from(families::help_context_for_current(hwnd)) },
    };
    let mut bytes = info.encode();
    let _ = winproc::call_window_proc(hwnd, ipc::win32_window::def_proc::uapi::WM_HELP, 0, winproc::LParam::Kernel(&mut bytes),
        winproc::CallKind::SENT);
}

/// WM_PRINT: erase and print the client through the window's own procedure,
/// then each visible child at its client origin. Answers TRUE.
/// # C: O(N_children) sends; # Sleeps: yes
pub(super) fn print(window: WindowId, hwnd: u64, dc: u64, flags: i64) -> u64 {
    if flags & PRF_ERASEBKGND != 0 { let _ = send::send_for_current(hwnd, WM_ERASEBKGND, dc, 0); }
    if flags & PRF_CLIENT == 0 { return 1; }
    let _ = send::send_for_current(hwnd, WM_PRINTCLIENT, dc, flags as u64);
    if flags & PRF_CHILDREN == 0 { return 1; }
    let children: alloc::vec::Vec<(u64, (i32, i32))> = with_entry(|entry| {
        entry.state.siblings_top_first(Some(window)).into_iter()
            .filter(|child| entry.state.get(*child).is_some_and(|record| record.is_visible()))
            .filter_map(|child| {
                let mut origin = [(0, 0)];
                entry.state.map_points(Some(child), Some(window), &mut origin)?;
                Some((child.raw() as u64, origin[0]))
            }).collect()
    }).unwrap_or_default();
    let child_flags = (PRF_NONCLIENT | PRF_CLIENT | PRF_ERASEBKGND | PRF_CHILDREN) as u64;
    for (child, offset) in children {
        let Ok(previous) = crate::nt_gdi::move_viewport_org_for_current(dc, offset, true) else { continue; };
        let _ = send::send_for_current(child, WM_PRINT, dc, child_flags);
        let _ = crate::nt_gdi::move_viewport_org_for_current(dc, previous, false);
    }
    1
}

/// WM_STYLECHANGED of a layered window's style: recompute the frame when a
/// frame-affecting bit changed. # C: O(1) plus the position; # Sleeps: yes
pub(super) fn layered_style_changed(hwnd: u64, lparam: i64) {
    let mut bytes = [0u8; STYLESTRUCT_BYTES];
    if lparam == 0 || uaccess::copy_from_user(&mut bytes, lparam as u64).is_err() { return; }
    let old = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let new = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    if layered_frame_changed(old, new) {
        let _ = crate::nt_wine_window::position::set(&[hwnd, 0, 0, 0, 0, 0, u64::from(LAYERED_FRAME_FLAGS)]);
    }
}

/// WM_INPUTLANGCHANGE: the thread now reports this layout; each child hears
/// the same notice. # C: O(N_children) sends; # Sleeps: yes
pub(super) fn input_lang_change(window: WindowId, wparam: u64, lparam: i64) {
    let Some(tid) = owner::current_tid() else { return; };
    let children = with_entry(|entry| {
        entry.state.record_keyboard_layout(tid, lparam as u64);
        entry.state.siblings_top_first(Some(window))
    }).unwrap_or_default();
    for child in children { let _ = send::send_for_current(child.raw() as u64, WM_INPUTLANGCHANGE, wparam, lparam as u64); }
}

/// IME messages go to the default IME window, whose answer is the result.
/// # C: O(N_windows) plus the send; # Sleeps: yes
pub(super) fn forward_to_ime(hwnd: u64, message: u32, wparam: u64, lparam: i64) -> u64 {
    internal_message::ime_target_for_current(hwnd).map_or(0, |ime| send::send_for_current(ime, message, wparam, lparam as u64))
}
