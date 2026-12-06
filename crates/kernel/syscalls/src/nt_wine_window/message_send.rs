//! Same-thread user32 dispatch setup; cross-thread execution belongs to the GUI send owner.
use crate::nt_message_params as params;
use crate::nt_window::winproc::CharMapping;

/// None requires owner-thread execution; Some is the raw result after local
/// publication. The header comes from the one window-procedure header owner.
/// # C: O(processes + windows); # Sleeps: usercopy only, no GUI lock retained
pub(crate) fn prepare_current(hwnd: u64, message: u32, wparam: u64, lparam: u64,
    pointer: u64, ansi: bool, selector: u64) -> Option<u64> {
    let dispatch = selector == params::GET_DISPATCH_PARAMS;
    if selector != crate::nt_window::send::policy::SEND_MESSAGE && !dispatch { return None; }
    // An unknown window or a broadcast is the send owner's to answer.
    let Some((_, same_thread)) = crate::nt_window::window_call_context_current(hwnd) else { return if dispatch { Some(0) } else { None }; };
    if !same_thread || pointer == 0 { return if dispatch { Some(0) } else { None }; }
    let mapping = if dispatch { CharMapping::DispatchMessage } else { CharMapping::SendMessage };
    let Some(header) = crate::nt_window::winproc::window_call_header(hwnd, message, wparam, lparam, ansi, mapping) else { return Some(0); };
    let ready = params::publish(pointer, &header, |address, bytes| uaccess::copy_to_user(address, bytes).is_ok());
    Some(if dispatch { ready as u64 } else { 0 })
}
