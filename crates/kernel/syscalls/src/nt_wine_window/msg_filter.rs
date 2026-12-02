//! `NtUserCallMsgFilter`: the `WH_SYSMSGFILTER` then `WH_MSGFILTER` chains
//! decide whether a modal loop's message is consumed. Without an installed
//! hook nothing is. Modal loops in the kernel offer their messages through
//! the same owner (`message_queue::modal_live`).
use ipc::win32_window::WinMessage;

pub(crate) const ORDINAL: u64 = 0x133a;
/// `MSG` on the 64-bit ABI: hwnd, message, wParam, lParam, time, pt, private.
pub(crate) const MSG_BYTES: usize = 48;
/// `MSGF_*` codes the kernel's own modal loops pass.
pub(crate) const MSGF_MENU: i32 = ipc::win32_menu::track_loop::MSGF_MENU as i32;
pub(crate) const MSGF_SCROLLBAR: i32 = 5;
pub(crate) const MSGF_MAX: i32 = 8;

/// The `MSG` record a hook is offered. # C: O(1)
pub(crate) fn encode(message: WinMessage, time: u32, pt: (i32, i32)) -> [u8; MSG_BYTES] {
    let mut bytes = [0u8; MSG_BYTES];
    bytes[0..8].copy_from_slice(&message.hwnd.map_or(0u64, |hwnd| hwnd.raw() as u64).to_le_bytes());
    bytes[8..12].copy_from_slice(&message.message.to_le_bytes());
    bytes[16..24].copy_from_slice(&message.wparam.to_le_bytes());
    bytes[24..32].copy_from_slice(&(message.lparam as u64).to_le_bytes());
    bytes[32..36].copy_from_slice(&time.to_le_bytes());
    bytes[36..40].copy_from_slice(&pt.0.to_le_bytes());
    bytes[40..44].copy_from_slice(&pt.1.to_le_bytes());
    bytes
}

/// The ordinal's answer: the caller's `MSG` offered to `filter` with the
/// code, and written back as the hooks left it. # C: O(1) plus the hooks
pub(crate) fn route(ordinal: u64, args: &[u64], filter: impl FnOnce(i32, &mut [u8; MSG_BYTES]) -> bool,
    read: impl FnOnce(u64, &mut [u8; MSG_BYTES]) -> bool, write: impl FnOnce(u64, &[u8; MSG_BYTES]) -> bool) -> Option<u64> {
    if ordinal != ORDINAL { return None; }
    let (pointer, code) = (args.first().copied().unwrap_or(0), args.get(1).copied().unwrap_or(0) as i32);
    let mut record = [0u8; MSG_BYTES];
    if pointer == 0 || !read(pointer, &mut record) { return Some(0); }
    let consumed = filter(code, &mut record);
    let _ = write(pointer, &record);
    Some(u64::from(consumed))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ipc::win32_window::WindowId;

    #[test]
    fn the_caller_msg_is_offered_with_its_code_and_written_back() {
        let mut user = encode(WinMessage { hwnd: WindowId::from_raw(0x10020), message: 0x200, wparam: 1, lparam: 0x0005_0004 }, 7, (3, 9));
        let address = user.as_mut_ptr() as u64;
        let read = |p: u64, out: &mut [u8; MSG_BYTES]| { assert_eq!(p, address); out.copy_from_slice(&user); true };
        let mut written = None;
        let answer = route(ORDINAL, &[address, MSGF_SCROLLBAR as u64], |code, record| {
            assert_eq!(code, MSGF_SCROLLBAR);
            assert_eq!(u32::from_le_bytes(record[8..12].try_into().unwrap()), 0x200);
            assert_eq!((i32::from_le_bytes(record[36..40].try_into().unwrap()), u32::from_le_bytes(record[32..36].try_into().unwrap())), (3, 7));
            record[16] = 9; true
        }, read, |_, record| { written = Some(*record); true });
        assert_eq!(answer, Some(1));
        assert_eq!(written.unwrap()[16], 9);
        assert_eq!(route(ORDINAL, &[0, 2], |_, _| panic!("no record, no hook"), |_, _| true, |_, _| true), Some(0));
        assert_eq!(route(0x1332, &[], |_, _| panic!("wrong ordinal consulted hooks"), |_, _| true, |_, _| true), None);
    }
}
