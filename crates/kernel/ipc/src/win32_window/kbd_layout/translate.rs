//! TranslateMessage: the character messages one retrieved key message makes
//! under the thread's key state and keyboard layout. This is the only source
//! of WM_CHAR/WM_SYSCHAR/WM_DEADCHAR for keyboard input; the display reports
//! keys, never the characters they produce.
//!
//! A dead key types nothing on its own: it answers its accent as a dead
//! character and is held. The next key either composes with it (one
//! character), or does not, and then both the accent and the key's own
//! character are typed.

use super::KbdLayout;

pub const WM_KEYDOWN: u32 = 0x0100;
pub const WM_KEYUP: u32 = 0x0101;
pub const WM_CHAR: u32 = 0x0102;
pub const WM_DEADCHAR: u32 = 0x0103;
pub const WM_SYSKEYDOWN: u32 = 0x0104;
pub const WM_SYSKEYUP: u32 = 0x0105;
pub const WM_SYSCHAR: u32 = 0x0106;
pub const WM_SYSDEADCHAR: u32 = 0x0107;
pub const WM_KEYLAST: u32 = 0x0109;
/// Key-down that carries a character in the high half of its lParam.
pub const VK_PACKET: u64 = 0xe7;
/// Key-down an input method processed.
pub const VK_PROCESSKEY: u64 = 0xe5;
/// Scan-code bit of a released key: such a translation produces no character.
pub const SCAN_KEY_UP: u32 = 0x8000;
/// Characters one translation can type: a held accent and the key's own.
pub const MAX_TYPED: usize = 2;

/// What one ToUnicodeEx answers: the characters typed, and whether the last
/// one is a dead key's accent now held.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ToUnicode { pub units: [u16; MAX_TYPED], pub len: usize, pub dead: bool }

impl ToUnicode {
    /// The count ToUnicodeEx returns: negative for a dead key. # C: O(1)
    pub fn count(&self) -> i32 { if self.dead { -(self.len as i32) } else { self.len as i32 } }
    /// # C: O(1)
    pub fn typed(&self) -> &[u16] { &self.units[..self.len] }
}

/// What one TranslateMessage call answers, and the messages it posts to the
/// key message's own window, in order.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Translation { pub result: bool, pub posts: [Option<(u32, u64, i64)>; MAX_TYPED] }

const fn answer(result: bool) -> Translation { Translation { result, posts: [None; MAX_TYPED] } }

/// Characters one key types under `state`. `held` is the accent a previous
/// dead key left, consumed or replaced here; a key that types nothing leaves
/// it held, and a released key types nothing. # C: O(N_char_entries + N_dead)
pub fn to_unicode(layout: &KbdLayout, vkey: u32, scan: u32, state: &[u8; 256], held: &mut u16) -> ToUnicode {
    let mut out = ToUnicode::default();
    if scan & SCAN_KEY_UP != 0 { return out; }
    let Some(mut typed) = layout.vkey_to_wchar(vkey, state) else { return out; };
    if *held != 0 {
        if let Some(composed) = layout.compose(*held, typed.unit) {
            typed.unit = composed; typed.dead = false; *held = 0;
        } else {
            out.units[0] = *held; out.len = 1; typed.dead = false;
        }
    }
    out.units[out.len] = typed.unit; out.len += 1;
    out.dead = typed.dead;
    *held = if typed.dead { typed.unit } else { 0 };
    out
}

/// Translate one retrieved message. `type_key` answers what a virtual key and
/// scan code type (`to_unicode` under the thread's key state, layout and held
/// accent); it runs only for a key-down that goes through the layout. An
/// input-method key goes to the input method, which this desktop does not
/// run, so it translates to nothing. # C: O(1) plus `type_key`
pub fn translate(message: u32, wparam: u64, lparam: i64, type_key: impl FnOnce(u32, u32) -> ToUnicode) -> Translation {
    if !(WM_KEYDOWN..=WM_KEYLAST).contains(&message) { return answer(false); }
    if message == WM_KEYUP || message == WM_SYSKEYUP { return answer(wparam != VK_PROCESSKEY); }
    if message != WM_KEYDOWN && message != WM_SYSKEYDOWN { return answer(true); }
    let system = message == WM_SYSKEYDOWN;
    let character = if system { WM_SYSCHAR } else { WM_CHAR };
    match wparam {
        VK_PACKET => { let mut out = answer(true);
            out.posts[0] = Some((character, (lparam as u32 >> 16) as u64, (lparam as u32 & 0xffff) as i64)); return out; }
        VK_PROCESSKEY => return answer(false),
        _ => {}
    }
    let scan = (lparam as u32 >> 16) & 0xffff;
    let typed = type_key(wparam as u32, scan);
    let mut out = answer(true);
    if typed.count() == -1 {
        out.posts[0] = Some((if system { WM_SYSDEADCHAR } else { WM_DEADCHAR }, typed.units[0] as u64, lparam));
    } else if typed.count() > 0 {
        for (slot, unit) in out.posts.iter_mut().zip(typed.typed()) { *slot = Some((character, *unit as u64, lparam)); }
    }
    out
}
