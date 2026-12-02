// Uniform caret syscall admission; a bitmap caret copies the caller's bitmap.
use crate::nt_window::caret::{self, live, publish::Current};
use ipc::win32_window::CaretPattern;

pub(crate) const GET_CARET_BLINK_TIME_ORDINAL: u64 = 0x13d5;
pub(crate) const GET_CARET_POS_ORDINAL: u64 = 0x13d6;
pub(crate) const SET_CARET_BLINK_TIME_ORDINAL: u64 = 0x153b;
/// CreateCaret bitmap argument naming the white caret.
const CARET_BITMAP_SOLID: u64 = 0;
/// CreateCaret bitmap argument naming the gray caret.
const CARET_BITMAP_GRAY: u64 = 1;

/// Complete the raw GetCaretPos contract after Main validates the user
/// pointer. The copyout is supplied by the raw boundary, outside GUI state.
/// # C: O(GUI entries + queues)
pub(crate) fn get_caret_pos(address: u64, copyout: impl FnOnce(u64, [u8; 8]) -> bool) -> Option<u64> {
    if address == 0 { return Some(0); }
    if address.checked_add(8).is_none() { return Some(0); }
    let position = crate::nt_window::caret::query::position_for_current();
    let Some(position) = position else { return Some(0); };
    let mut bytes = [0u8; 8];
    bytes[0..4].copy_from_slice(&position.x.to_le_bytes());
    bytes[4..8].copy_from_slice(&position.y.to_le_bytes());
    Some(copyout(address, bytes) as u64)
}

/// Route caret settings and position through the same bounded copyout seam as
/// the raw kernel entry. The callback is never called while canonical state is
/// borrowed, and receives exactly the eight-byte POINT payload.
/// # C: O(GUI entries + queues + bounded usercopy)
pub(crate) fn dispatch_with_copyout(ordinal: u64, args: [u64; 4], copyout: impl FnOnce(u64, [u8; 8]) -> bool) -> Option<u64> {
    match ordinal {
        GET_CARET_BLINK_TIME_ORDINAL => return Some(crate::nt_window::settings::get_caret_blink_time()),
        SET_CARET_BLINK_TIME_ORDINAL => return Some(crate::nt_window::settings::set_caret_blink_time(args[0] as u32) as u64),
        GET_CARET_POS_ORDINAL => return get_caret_pos(args[0], copyout),
        _ => {}
    }
    let mut sink = Current;
    Some(match ordinal {
        caret::CREATE_CARET_ORDINAL => create(args, &mut sink),
        caret::DESTROY_CARET_ORDINAL => live::destroy_caret_for_current(&mut sink),
        caret::SET_CARET_POS_ORDINAL => live::set_caret_pos_for_current(args[0] as i32, args[1] as i32, &mut sink),
        caret::SHOW_CARET_ORDINAL => live::show_caret_for_current(args[0], &mut sink),
        caret::HIDE_CARET_ORDINAL => live::hide_caret_for_current(args[0], &mut sink),
        _ => return None,
    })
}

/// Bitmap handle 0 is the white caret and 1 the gray one; any other handle
/// must name a bitmap, whose private copy sets the extent and pixels.
/// # C: O(GUI entries + queues + bitmap pixels)
fn create(args: [u64; 4], sink: &mut Current) -> u64 {
    let (hwnd, bitmap, width, height) = (args[0], args[1], args[2] as i32, args[3] as i32);
    if hwnd == 0 { return 0; }
    match bitmap {
        CARET_BITMAP_SOLID => live::create_caret_for_current(hwnd, width, height, sink),
        CARET_BITMAP_GRAY => live::create_pattern_for_current(hwnd, width, height, CaretPattern::Gray, sink),
        _ => {
            let Ok(handle) = u32::try_from(bitmap) else { return 0; };
            let Some((width, height, pixels)) = crate::nt_gdi::caret_image_for_current(handle, live::MAX_CARET_PIXELS) else { return 0; };
            live::create_bitmap_for_current(hwnd, width, height, pixels, sink)
        }
    }
}

#[cfg(target_os = "oxide-kernel")]
pub(crate) fn dispatch(ordinal: u64, args: [u64; 4]) -> Option<u64> {
    dispatch_with_copyout(ordinal, args, |address, bytes| uaccess::copy_to_user(address, &bytes).is_ok())
}

#[cfg(not(target_os = "oxide-kernel"))]
pub(crate) fn dispatch(ordinal: u64, args: [u64; 4]) -> Option<u64> {
    dispatch_with_copyout(ordinal, args, |_, _| false)
}
