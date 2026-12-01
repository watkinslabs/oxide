//! Reply copy-back: which bytes of the client's packed record return to the
//! caller's lParam (or, for selection getters, to both parameter pointers).
use super::memory::{read_u64, string_size_in, u32_at, Memory};
use super::uapi::*;

/// Copy one reply back. `reply` is the client's record, already bounded by
/// the message's reply size. Writes that fault are dropped; `false` reports
/// one did. # C: O(reply)
pub(crate) fn copy_result(mem: &mut impl Memory, reply: &mut [u8], result: u64, message: u32, wparam: u64, lparam: u64, ansi: bool) -> bool {
    let size = reply.len();
    if size == 0 { return true; }
    let copy = match message {
        WM_NCCREATE | WM_CREATE => {
            // Name and class pointers never change on the caller's side.
            if size < CREATESTRUCT_BYTES { return true; }
            return mem.write(lparam, &reply[..CREATESTRUCT_STYLE_END])
                && mem.write(lparam.wrapping_add(CREATESTRUCT_EX_STYLE as u64), &reply[CREATESTRUCT_EX_STYLE..CREATESTRUCT_EX_STYLE + DWORD_BYTES]);
        }
        WM_NCCALCSIZE if wparam != 0 => {
            if size < NCCALCSIZE_BYTES + WINDOWPOS_BYTES { return true; }
            let Some(lppos) = read_u64(mem, lparam.wrapping_add(NCCALCSIZE_LPPOS as u64)) else { return false; };
            return mem.write(lparam, &reply[..NCCALCSIZE_LPPOS])
                && mem.write(lppos, &reply[NCCALCSIZE_BYTES..NCCALCSIZE_BYTES + WINDOWPOS_BYTES]);
        }
        WM_NCCALCSIZE => RECT_BYTES,
        WM_GETTEXT => {
            if result == 0 { let unit = super::memory::char_size(ansi).min(size); reply[..unit].fill(0); }
            string_size_in(reply, ansi)
        }
        CB_GETLBTEXT | LB_GETTEXT => size,
        WM_ASKCBFORMATNAME | EM_GETLINE => string_size_in(reply, ansi),
        WM_GETMINMAXINFO => MINMAXINFO_BYTES,
        WM_MEASUREITEM => MEASUREITEMSTRUCT_BYTES,
        WM_WINDOWPOSCHANGING => WINDOWPOS_BYTES,
        WM_STYLECHANGING => STYLESTRUCT_BYTES,
        SBM_SETSCROLLINFO | SBM_GETSCROLLINFO => SCROLLINFO_BYTES,
        SBM_GETSCROLLBARINFO => SCROLLBARINFO_BYTES,
        EM_GETSEL | SBM_GETRANGE | CB_GETEDITSEL => {
            // Start goes to the wParam pointer, end to the lParam pointer,
            // each only when the caller passed one.
            if size < SELECTION_BYTES { return true; }
            let mut ok = true;
            if wparam != 0 { ok &= mem.write(wparam, &u32_at(reply, 0).to_le_bytes()); }
            if lparam != 0 { ok &= mem.write(lparam, &u32_at(reply, DWORD_BYTES).to_le_bytes()); }
            return ok;
        }
        WM_SIZING | WM_MOVING | EM_GETRECT | EM_SETRECT | EM_SETRECTNP | LB_GETITEMRECT | CB_GETDROPPEDCONTROLRECT => RECT_BYTES,
        LB_GETSELITEMS => wparam.wrapping_mul(DWORD_BYTES as u64) as usize,
        WM_NEXTMENU => MDINEXTMENU_BYTES,
        CB_GETCOMBOBOXINFO => COMBOBOXINFO_BYTES,
        WM_MDIGETACTIVE if lparam != 0 => BOOL_BYTES,
        _ => return true,
    };
    let copy = copy.min(size);
    copy == 0 || mem.write(lparam, &reply[..copy])
}
