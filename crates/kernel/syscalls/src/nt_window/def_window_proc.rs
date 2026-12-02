// Default window procedure executor: the single entry every default-procedure
// message takes, from the runtime's DefWindowProc callback and from the
// DefaultWindowProc service alike. The window manager decides
// (`WindowManager::default_action`); this carries the decision out through
// the owner of each effect.
//
// Module manifest: `set_cursor.rs` and `mouse_activate.rs` hold the
// parent-first WM_SETCURSOR and WM_MOUSEACTIVATE flows; `def_proc_effects.rs`
// the effects that track a menu, call back into the client, build a send's
// record or walk children.
use super::*;
use ipc::win32_window::{DefaultAction, WindowId};
use syscall::{nt::{NtCall, NtService}, SyscallArgs};
use ipc::win32_window::nonclient_menu::WM_SYSCOMMAND;
use winproc::cbt::{CbtParam, HCBT_SYSCOMMAND};
#[path = "set_cursor.rs"] mod set_cursor;
#[path = "mouse_activate.rs"] mod mouse_activate;
#[path = "def_proc_effects.rs"] mod effects;

const RDW_ERASE: u32 = 0x0004;
const RDW_VALIDATE: u32 = 0x0008;
const RDW_ALLCHILDREN: u32 = 0x0080;
const RDW_ERASENOW: u32 = 0x0200;
/// `WINDOWPOS.flags` on the 64-bit ABI.
const WINDOWPOS_FLAGS: u64 = 32;

pub(super) fn with_entry<T>(f: impl FnOnce(&mut GuiEntry) -> T) -> Option<T> {
    let cur = sched::live::current().filter(|task| task.is_nt_personality())?;
    let mut entries = GUI.lock();
    let entry = entries.iter_mut().find(|entry| entry.group.ptr_eq(&Arc::downgrade(&cur.thread_group)))?;
    Some(f(entry))
}

fn win_bool(status: u64) -> u64 { (status == STATUS_SUCCESS) as u64 }

fn native(service: NtService, a0: u64, a1: u64, a2: u64) -> u64 {
    dispatch(NtCall { service, args: SyscallArgs { a0, a1, a2, a3: 0, a4: 0, a5: 0 } }).unwrap_or(STATUS_INVALID_PARAMETER)
}

/// DefWindowProc for one message. # C: O(N_windows) plus the effect's owner; # Sleeps: yes
pub(crate) fn for_current(hwnd: u64, message: u32, wparam: u64, lparam: i64) -> u64 {
    let Some(window) = valid_window(hwnd) else { return 0; };
    // An enabled window's system command is offered to the CBT hook first.
    if message == WM_SYSCOMMAND && with_entry(|entry| entry.state.is_enabled(window)).unwrap_or(false)
        && winproc::call_cbt(HCBT_SYSCOMMAND, wparam, CbtParam::Value(lparam as u64)) { return 0; }
    let Some(Some(action)) = with_entry(|entry| entry.state.default_action(window, message, wparam, lparam)) else { return 0; };
    match action {
        DefaultAction::Return(value) => value as u64,
        // DestroyWindow runs the full destruction sequence, WM_DESTROY included.
        DefaultAction::Destroy => { let _ = native(NtService::DestroyWindow, hwnd, 0, 0); 0 }
        DefaultAction::Paint => default_paint::for_current(hwnd),
        DefaultAction::EraseBackground => erase_background::kernel::for_current(message, hwnd, wparam).unwrap_or(0),
        DefaultAction::ControlColor { message } => control_color::for_current(hwnd, message, wparam).unwrap_or(0),
        DefaultAction::SetCursor => set_cursor::for_current(hwnd, wparam, lparam),
        DefaultAction::MouseActivate => mouse_activate::for_current(hwnd, wparam, lparam),
        DefaultAction::NonclientPaint => {
            // The frame goes on before the menu bar, whose band is inside it.
            let _ = nonclient_frame::nc_paint_for_current(hwnd);
            let _ = menu_raw::bar::nc_paint_for_current(hwnd);
            0
        }
        DefaultAction::NonclientCalcSize => {
            // The frame's band comes off first, then the menu bar's.
            let _ = nonclient_frame::nc_calc_size_for_current(hwnd, lparam as u64);
            menu_raw::bar::nc_calc_size_for_current(hwnd, lparam as u64).unwrap_or(0)
        }
        DefaultAction::NonclientHitTest { fallback } =>
            menu_raw::bar::hit_test_for_current(hwnd, lparam).map_or(fallback as u64, |hit| hit as i64 as u64),
        DefaultAction::NonclientActivate { active } => { let _ = with_entry(|entry| entry.state.set_nc_active(window, active)); 1 }
        DefaultAction::Menu => menu_raw::bar::default_proc_for_current(hwnd, message, wparam, lparam).unwrap_or(0),
        DefaultAction::NcRightPress { hit } => { effects::nc_right_press(hwnd, window, hit); 0 }
        DefaultAction::TrackScroll { bar } => { scroll::track_live::track_nonclient(hwnd, bar, lparam as u64); 0 }
        DefaultAction::ScrollHover { horizontal, vertical, leave } => {
            for (named, bar) in [(horizontal, ipc::win32_window::SB_HORZ), (vertical, ipc::win32_window::SB_VERT)] {
                if named { scroll::track_live::nonclient_hover(hwnd, bar, leave, lparam as u64); }
            }
            0
        }
        DefaultAction::SetText => win_bool(native(NtService::SetWindowText, hwnd, lparam as u64, 0)),
        DefaultAction::GetText => native(NtService::GetWindowText, hwnd, lparam as u64, wparam),
        DefaultAction::GetTextLength => window_text_length_for_current(hwnd).unwrap_or(0),
        DefaultAction::Send { target, message, wparam, lparam, answer } => {
            let result = send::send_for_current(target.raw() as u64, message, wparam, lparam as u64);
            if answer { result } else { 0 }
        }
        DefaultAction::SetFocus => { let _ = native(NtService::SetFocusWindow, hwnd, 0, 0); 0 }
        DefaultAction::CancelMode => { cancel_mode(window); 0 }
        DefaultAction::SetRedraw(on) => { set_redraw(window, hwnd, on); 0 }
        DefaultAction::SyncPaint => { let _ = redraw::for_current(hwnd, 0, 0, RDW_ERASENOW | RDW_ERASE | RDW_ALLCHILDREN); 0 }
        DefaultAction::Show { command, popups } => { show(hwnd, command, popups); 0 }
        DefaultAction::ShowOwnedPopup { show } => { show_window::owned_popup_default_for_current(hwnd, show); 0 }
        DefaultAction::WindowPosChanging { minimized } => show_window::window_pos_changing_for_current(hwnd, lparam as u64, minimized),
        DefaultAction::WindowPosChanged(sizes) => {
            if let Some(flags) = (lparam as u64).checked_add(WINDOWPOS_FLAGS).and_then(|at| uaccess::get_user_u32(at).ok()) {
                send_geometry(hwnd, sizes, flags);
            }
            0
        }
        DefaultAction::ResetKeyMenu => { let _ = with_entry(|entry| entry.key_menu.reset()); 0 }
        DefaultAction::SystemMenuClose => { effects::system_menu_close(hwnd, lparam); 0 }
        DefaultAction::PopupSystemMenu { x, y } => { effects::popup_system_menu(hwnd, x, y); 0 }
        DefaultAction::ContextSystemMenu { x, y, fallback } => { effects::context_system_menu(hwnd, x, y, fallback, lparam); 0 }
        DefaultAction::SetIcon { kind, icon, caption } => effects::set_icon(hwnd, kind, icon, caption),
        DefaultAction::LoadDragIcon { instance } => effects::load_drag_icon(instance),
        DefaultAction::Help => { effects::help(window, hwnd); 0 }
        DefaultAction::Print { flags } => effects::print(window, hwnd, wparam, flags),
        DefaultAction::LayeredStyleChanged => { effects::layered_style_changed(hwnd, lparam); 0 }
        DefaultAction::ActivateLayout(layout) => { let _ = user_input::activate_keyboard_layout_for_current(layout); 0 }
        DefaultAction::InputLangChange => { effects::input_lang_change(window, wparam, lparam); 0 }
        DefaultAction::ForwardToIme => effects::forward_to_ime(hwnd, message, wparam, lparam),
    }
}

/// The default WM_WINDOWPOSCHANGED of a committed position with `flags`, for
/// a window that has no procedure to call the default procedure itself.
/// # C: O(N_windows) plus the sends; # Sleeps: yes
pub(crate) fn window_pos_changed_for_current(hwnd: u64, flags: u32) {
    let Some(window) = valid_window(hwnd) else { return; };
    let Some(Some(sizes)) = with_entry(|entry| entry.state.size_messages(window)) else { return; };
    send_geometry(hwnd, sizes, flags);
}

/// WM_MOVE, then WM_SIZE, each only if the position's flags call for it.
/// # Sleeps: yes
fn send_geometry(hwnd: u64, sizes: ipc::win32_window::SizeMessages, flags: u32) {
    let (moved, sized) = ipc::win32_window::SizeMessages::for_flags(flags);
    if moved { let _ = send::send_for_current(hwnd, ipc::win32_window::WM_MOVE, 0, sizes.move_lparam as u64); }
    if sized { let _ = send::send_for_current(hwnd, ipc::win32_window::WM_SIZE, sizes.size_wparam, sizes.size_lparam as u64); }
}

/// End the menu this window owns or shows, and release its capture.
/// # C: O(N_windows)
fn cancel_mode(window: WindowId) {
    let _ = menu_raw::cancel_mode_for_current(window.raw() as u64);
    let captured = with_entry(|entry| entry.state.captured() == Some(window)).unwrap_or(false);
    if captured { let _ = user_input::release_capture_for_current(); }
}

/// Suppressing redraw validates the whole tree, then clears WS_VISIBLE; allowing
/// it sets WS_VISIBLE back. Only the style bit changes, never the visibility
/// the window manager tracks. # C: O(N_windows)
fn set_redraw(window: WindowId, hwnd: u64, on: bool) {
    use ipc::win32_window::styles::WS_VISIBLE;
    if !on { let _ = redraw::for_current(hwnd, 0, 0, RDW_ALLCHILDREN | RDW_VALIDATE); }
    let _ = with_entry(|entry| entry.state.set_style_bits(window, if on { WS_VISIBLE } else { 0 }, if on { 0 } else { WS_VISIBLE }));
}

/// SC_MINIMIZE hides owned popups after the show; SC_MAXIMIZE and SC_RESTORE
/// of a minimized window show them before it. # C: O(N_windows²) plus the sends
fn show(hwnd: u64, command: u32, popups: Option<bool>) {
    if popups == Some(true) { show_window::show_owned_popups_for_current(hwnd, true); }
    let _ = show_window::show_for_current(hwnd, command);
    if popups == Some(false) { show_window::show_owned_popups_for_current(hwnd, false); }
}
