//! TranslateMessage: the character message one retrieved key message makes
//! under the thread's key state and keyboard layout. This is the only source
//! of WM_CHAR/WM_SYSCHAR for keyboard input; the display reports keys, never
//! the characters they produce.

pub const WM_KEYDOWN: u32 = 0x0100;
pub const WM_KEYUP: u32 = 0x0101;
pub const WM_CHAR: u32 = 0x0102;
pub const WM_SYSKEYDOWN: u32 = 0x0104;
pub const WM_SYSKEYUP: u32 = 0x0105;
pub const WM_SYSCHAR: u32 = 0x0106;
pub const WM_KEYLAST: u32 = 0x0109;
/// Key-down that carries a character in the high half of its lParam.
pub const VK_PACKET: u64 = 0xe7;
/// Key-down an input method processed.
pub const VK_PROCESSKEY: u64 = 0xe5;
/// Scan-code bit of a released key: such a translation produces no character.
pub const SCAN_KEY_UP: u32 = 0x8000;

/// What one TranslateMessage call answers, and the one message it posts to the
/// key message's own window.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Translation { pub result: bool, pub post: Option<(u32, u64, i64)> }

const fn answer(result: bool) -> Translation { Translation { result, post: None } }

/// Character one key makes under `state`, or `None`; a released key makes
/// none. # C: O(N_char_entries)
pub fn to_unicode(vkey: u32, scan: u32, state: &[u8; 256]) -> Option<u16> {
    if scan & SCAN_KEY_UP != 0 { return None; }
    super::vkey_to_wchar(vkey, state)
}

/// Translate one retrieved message. `state` is read only for a key-down that
/// goes through the layout. An input-method key goes to the input method,
/// which this desktop does not run, so it translates to nothing.
/// # C: O(N_char_entries)
pub fn translate(message: u32, wparam: u64, lparam: i64, state: impl FnOnce() -> [u8; 256]) -> Translation {
    if !(WM_KEYDOWN..=WM_KEYLAST).contains(&message) { return answer(false); }
    if message == WM_KEYUP || message == WM_SYSKEYUP { return answer(wparam != VK_PROCESSKEY); }
    if message != WM_KEYDOWN && message != WM_SYSKEYDOWN { return answer(true); }
    let character = if message == WM_KEYDOWN { WM_CHAR } else { WM_SYSCHAR };
    match wparam {
        VK_PACKET => return Translation { result: true,
            post: Some((character, (lparam as u32 >> 16) as u64, (lparam as u32 & 0xffff) as i64)) },
        VK_PROCESSKEY => return answer(false),
        _ => {}
    }
    let scan = (lparam as u32 >> 16) & 0xffff;
    let post = to_unicode(wparam as u32, scan, &state()).map(|unit| (character, unit as u64, lparam));
    Translation { result: true, post }
}
