//! Live hand-off: each internal message enters the owner of its work, on the
//! window's own thread, with no GUI lock held by this module.
use super::*;
use crate::nt_window::winproc::{call_hook, hook::HookCall, uapi::HC_ACTION, LParam};

/// The `WINDOWPOS` a message carries: the record a cross-thread send owns, or
/// a pointer into the caller's own memory. # C: O(1); # Sleeps: usercopy
fn windowpos(lparam: &LParam<'_>) -> Option<[u64; 7]> {
    let mut bytes = [0u8; WINDOWPOS_BYTES];
    match lparam {
        LParam::Kernel(record) => bytes.copy_from_slice(record.get(..WINDOWPOS_BYTES)?),
        LParam::Value(0) => return None,
        LParam::Value(pointer) => uaccess::copy_from_user(&mut bytes, *pointer).ok()?,
    }
    Some(windowpos_args(&bytes))
}

/// Run one internal message for `hwnd` and answer what its owner answers.
/// # C: the selected owner's cost; # Sleeps: as the owner
/// # Ctx: NT syscall work fn on the window's thread, no GUI lock held
pub(crate) fn handle(hwnd: u64, msg: u32, wparam: u64, record: LParam<'_>) -> u64 {
    let lparam = match record { LParam::Value(value) => value, LParam::Kernel(_) => 0 };
    let kind = classify(msg, wparam, lparam);
    if desktop_refuses(kind) && crate::nt_window::desktop::resolve_for_current().is_some_and(|desktop| u64::from(desktop) == hwnd) { return 0; }
    match kind {
        Internal::Destroy => u64::from(crate::nt_window::destroy::destroy_for_current(hwnd) == 0),
        Internal::SetWindowPos => windowpos(&record).map_or(0, |args| crate::nt_wine_window::position::set(&args)),
        Internal::DisplayConfigure => windowpos(&record).map_or(0, |args| crate::nt_window::position::apply_display_for_current(args)),
        Internal::Show { command } => crate::nt_window::show_window::show_for_current(hwnd, command),
        Internal::SetParent { parent } => crate::nt_window::set_parent_for_current(hwnd, parent).unwrap_or(0),
        Internal::SetWindowLong { offset, width } =>
            crate::nt_window::set_window_long_with_encoding_for_current(hwnd, offset, width, lparam, true).unwrap_or(0),
        Internal::SetStyle { set, clear } => u64::from(crate::nt_window::show_window::set_style_bits_for_current(hwnd, set, clear)),
        Internal::SetActiveWindow { window } => crate::nt_window::activation::set_active_window_message_for_current(hwnd, window, lparam),
        Internal::DisplayFocus { focused } => { crate::nt_window::activation::display_focus_for_current(hwnd, focused); 0 }
        Internal::LowLevelHook => {
            let mut bytes = [0u8; HOOK_EXTRA_BYTES];
            if lparam == 0 || uaccess::copy_from_user(&mut bytes, lparam).is_err() { return 0; }
            let (handle, hook_lparam) = hook_extra(&bytes);
            let Some(hook) = u32::try_from(handle).ok().and_then(crate::nt_window::hook_by_handle) else { return 0; };
            let call = HookCall { proc: hook.proc_address, handle: hook.handle as u64, id: hook.id, code: HC_ACTION, wparam,
                lparam: hook_lparam, prev_unicode: true, next_unicode: hook.unicode, module: &hook.module };
            call_hook(&call, &[], &[])
        }
        Internal::ImeNotify => match ime_target_for_current(hwnd) {
            Some(target) => crate::nt_window::send::send_for_current(target, WM_IME_NOTIFY, wparam, lparam),
            None => 0,
        },
        Internal::TrackMouseEvent { flags, hover } => crate::nt_wine_window::track_mouse_event_for(flags, hwnd, hover, |_| 1),
        // The window's state as the display holds it is republished.
        Internal::UpdateWindowState => { let _ = crate::nt_window::bridge::publish_visibility_current(hwnd); 0 }
        Internal::Answer(value) => value,
    }
}

/// The default IME window an IME message for `hwnd` goes to, unless there is
/// none or it is the window's own parent. # C: O(N_windows)
pub(crate) fn ime_target_for_current(hwnd: u64) -> Option<u64> {
    let now = timekeeper::monotonic_ns();
    let ime = crate::nt_window::imc::query_window_facts(hwnd, crate::nt_wine_window::query_window::WINDOW_DEFAULT_IME_WINDOW, now)
        .map_or(0, |facts| facts.default_ime_window);
    use crate::nt_wine_window::hwnd_call::{answer, Answer, GET_PARENT};
    let parent = match answer(GET_PARENT, hwnd, crate::nt_window::hwnd_snapshot_for_current(hwnd)) { Answer::Value(parent) => parent, Answer::InvalidWindow | Answer::Unsupported(_) => 0 };
    ime_notify_target(ime, parent)
}
