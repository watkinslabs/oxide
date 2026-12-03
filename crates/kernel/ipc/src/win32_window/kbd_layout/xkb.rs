//! Keyboard layouts built from a display keymap (`nt_compositor::keymap`).
//!
//! The virtual key of each physical key comes from the scan-code table of the
//! layout's family, chosen by the layout's language: German keyboards are
//! QWERTZ, French ones AZERTY, Dvorak variants Dvorak, every other one keeps
//! the US positions. The characters come from the keymap: plain, Shift,
//! level three (Control+Alt, which is how right Alt reports on such a layout)
//! and Shift + level three. Caps Lock that acts as Shift is the key's
//! caps-lock attribute; any other effect is its own caps-on entry. Control characters are layout invariant and come from the
//! US table.

use alloc::vec::Vec;
use syscall::nt_compositor::keymap::{self, DEAD, LEVELS};
use super::{KbdLayout, scan_to_vkey_table};
use super::super::kbd_tables::{VkToWchars, CAPLOK, SGCAPS, SHFT_INVALID, KBDNUMPAD, VK_TO_WCHARS, WCH_NONE};

/// Column per modifier bits (Shift 1, Control 2, Alt 4): Alt alone types the
/// plain columns, Control alone has none of its own (the US table answers),
/// Control+Alt is level three.
pub const XKB_MOD_NUMBER: [u8; 8] = [0, 1, SHFT_INVALID, SHFT_INVALID, 0, 1, 2, 3];
const LEVEL_THREE: usize = 2;
const VK_DELETE: u8 = 0x2e;
const VK_DECIMAL: u8 = 0x6e;
/// Keys whose characters are control characters and identical in every
/// layout: Cancel, Backspace, Tab, Enter, Escape.
const CONTROL_KEYS: [u8; 5] = [0x03, 0x08, 0x09, 0x0d, 0x1b];
const LANG_NEUTRAL_UNSPECIFIED: u16 = 0x1000;

/// Language of each two-letter XKB layout name.
const LANGIDS: &[(&[u8], u16)] = &[
    (b"af", 0x048c), (b"al", 0x041c), (b"am", 0x042b), (b"at", 0x0c07), (b"au", 0x0c09), (b"az", 0x042c),
    (b"ba", 0x201a), (b"bd", 0x0445), (b"be", 0x080c), (b"bg", 0x0402), (b"br", 0x0816), (b"bt", 0x0c51),
    (b"bw", 0x0832), (b"by", 0x0423), (b"ca", 0x1009), (b"cd", 0x100c), (b"ch", 0x0807), (b"cm", 0x2c0c),
    (b"cn", 0x0404), (b"cz", 0x0405), (b"de", 0x0407), (b"dk", 0x0406), (b"dz", 0x085f), (b"ee", 0x0425),
    (b"es", 0x040a), (b"et", 0x045e), (b"fi", 0x040b), (b"fo", 0x0438), (b"fr", 0x040c), (b"gb", 0x0809),
    (b"ge", 0x0437), (b"gh", 0x1009), (b"gn", 0x0c00), (b"gr", 0x0408), (b"hr", 0x041a), (b"hu", 0x040e),
    (b"id", 0x0421), (b"ie", 0x1809), (b"il", 0x040d), (b"in", 0x0439), (b"iq", 0x0801), (b"ir", 0x0429),
    (b"is", 0x040f), (b"it", 0x0410), (b"jp", 0x0411), (b"ke", 0x0c00), (b"kg", 0x0440), (b"kh", 0x0453),
    (b"kr", 0x0412), (b"kz", 0x043f), (b"la", 0x0454), (b"lk", 0x045b), (b"lt", 0x0427), (b"lv", 0x0426),
    (b"ma", 0x1801), (b"md", 0x1018), (b"me", 0x2c1a), (b"mk", 0x042f), (b"ml", 0x0c00), (b"mm", 0x0455),
    (b"mn", 0x0450), (b"mt", 0x043a), (b"mv", 0x0465), (b"my", 0x043e), (b"ng", 0x1009), (b"nl", 0x0413),
    (b"no", 0x0414), (b"np", 0x0461), (b"ph", 0x0464), (b"pk", 0x0420), (b"pl", 0x0415), (b"pt", 0x0416),
    (b"ro", 0x0418), (b"rs", 0x081a), (b"ru", 0x0419), (b"se", 0x041d), (b"si", 0x0424), (b"sk", 0x041b),
    (b"sn", 0x0488), (b"sy", 0x045a), (b"tg", 0x100c), (b"th", 0x041e), (b"tj", 0x0428), (b"tm", 0x0442),
    (b"tr", 0x041f), (b"tw", 0x1004), (b"tz", 0x1041), (b"ua", 0x0422), (b"us", 0x0409), (b"uz", 0x0843),
    (b"vn", 0x042a), (b"za", 0x1c09),
    (b"ara", 0x0401), (b"epo", 0x0c00), (b"mao", 0x0481), (b"brai", 0x0c00), (b"latam", 0x100a),
];
const LANG_FRENCH: u16 = 0x040c;
const LANG_GERMAN: u16 = 0x0407;
const LANG_GERMAN_SWISS: u16 = 0x0807;

/// Plain scan codes whose virtual key differs from the US positions, per
/// keyboard family.
const QWERTZ: &[(u8, u8)] = &[(0x0c, 0xdb), (0x0d, 0xdd), (0x15, b'Z'), (0x1a, 0xba), (0x1b, 0xbb), (0x27, 0xc0),
    (0x28, 0xde), (0x29, 0xdc), (0x2b, 0xbf), (0x2c, b'Y'), (0x35, 0xbd)];
const AZERTY: &[(u8, u8)] = &[(0x0c, 0xdb), (0x0d, 0xbb), (0x10, b'A'), (0x11, b'Z'), (0x1a, 0xdd), (0x1b, 0xba),
    (0x1e, b'Q'), (0x27, b'M'), (0x28, 0xc0), (0x29, 0xde), (0x2b, 0xdc), (0x2c, b'W'), (0x32, 0xbc),
    (0x33, 0xbe), (0x34, 0xbf), (0x35, 0xdf)];
const DVORAK: &[(u8, u8)] = &[(0x0c, 0xdb), (0x0d, 0xdd), (0x10, 0xde), (0x11, 0xbc), (0x12, 0xbe), (0x13, b'P'),
    (0x14, b'Y'), (0x15, b'F'), (0x16, b'G'), (0x17, b'C'), (0x18, b'R'), (0x19, b'L'), (0x1a, 0xbf),
    (0x1b, 0xbb), (0x1e, b'A'), (0x1f, b'O'), (0x20, b'E'), (0x21, b'U'), (0x22, b'I'), (0x23, b'D'),
    (0x24, b'H'), (0x25, b'T'), (0x26, b'N'), (0x27, b'S'), (0x28, 0xbd), (0x29, 0xc0), (0x2b, 0xdc),
    (0x2c, 0xba), (0x2d, b'Q'), (0x2e, b'J'), (0x2f, b'K'), (0x30, b'X'), (0x31, b'B'), (0x32, b'M'),
    (0x33, b'W'), (0x34, b'V'), (0x35, b'Z')];

/// The layout part of a `layout[:variant]` name. # C: O(N_name)
fn layout_part(name: &[u8]) -> &[u8] { name.split(|byte| *byte == b':').next().unwrap_or(name) }

/// Language one XKB layout name types; an unknown name is the neutral
/// unspecified language. # C: O(N_langids)
pub fn langid(name: &[u8]) -> u16 {
    let layout = layout_part(name);
    LANGIDS.iter().find(|(key, _)| *key == layout).map_or(LANG_NEUTRAL_UNSPECIFIED, |(_, lang)| *lang)
}

/// Scan-code family of one layout. # C: O(N_name)
fn family(name: &[u8], lang: u16) -> &'static [(u8, u8)] {
    if name.windows(6).any(|window| window == b"dvorak") { return DVORAK; }
    match lang { LANG_FRENCH => AZERTY, LANG_GERMAN | LANG_GERMAN_SWISS => QWERTZ, _ => &[] }
}

/// One keymap character as a table column: its unit, or `WCH_NONE` for none,
/// a control character or one outside the 16-bit plane. # C: O(1)
fn unit(value: u32) -> (u16, bool) {
    let scalar = value & !DEAD;
    if scalar == 0 || scalar > 0xffff || scalar < 0x20 || scalar == 0x7f { return (WCH_NONE, false); }
    (scalar as u16, value & DEAD != 0)
}

/// Whether Caps Lock acts on a key as Shift does: each level pair swaps and
/// nothing else changes. # C: O(LEVELS)
fn caps_is_shift(key: &keymap::Key) -> bool {
    key.caps[0] == key.plain[1] && key.caps[1] == key.plain[0] && key.caps[2] == key.plain[3] && key.caps[3] == key.plain[2]
}

/// # C: O(LEVELS)
fn entry(vkey: u8, levels: &[u32; LEVELS], attributes: u8) -> VkToWchars {
    let mut out = VkToWchars { vkey, attributes, wch: [WCH_NONE; LEVELS], modifications: LEVELS, dead: 0 };
    for (column, value) in levels.iter().enumerate() {
        let (unit, dead) = unit(*value);
        out.wch[column] = unit;
        if dead { out.dead |= 1 << column; }
    }
    out
}

/// Build one layout from the keymap's description of it. # C: O(N_keys + SCAN_TABLE + N_dead)
pub fn build(layout: &keymap::Layout, hkl: u64) -> KbdLayout {
    let lang = langid(&layout.name);
    let mut scan = scan_to_vkey_table();
    for (code, vkey) in family(&layout.name, lang) { scan[*code as usize] = *vkey as u16; }
    let mut chars = Vec::new();
    let mut altgr = false;
    for key in &layout.keys {
        let raw = scan[key.scan as usize];
        let mut vkey = (raw & 0xff) as u8;
        if raw == 0 || CONTROL_KEYS.contains(&vkey) { continue; }
        // A keypad key states its Num Lock level: the decimal key types its
        // separator as the decimal key, the digits come from the US table.
        if raw & KBDNUMPAD != 0 { if vkey != VK_DELETE { continue; } vkey = VK_DECIMAL; }
        // Caps Lock acting as Shift is the key's attribute; any other effect
        // is a caps-on entry ahead of the plain one.
        let caps = key.caps != key.plain;
        let shiftlike = caps && caps_is_shift(key);
        let plain = entry(vkey, &key.plain, if shiftlike { CAPLOK } else { 0 });
        if plain.wch.iter().all(|unit| *unit == WCH_NONE) { continue; }
        altgr |= plain.wch[LEVEL_THREE..].iter().any(|unit| *unit != WCH_NONE);
        if caps && !shiftlike { chars.push(entry(vkey, &key.caps, SGCAPS)); }
        chars.push(plain);
    }
    chars.extend(VK_TO_WCHARS.iter().filter(|entry| CONTROL_KEYS.contains(&entry.vkey)).copied());
    let dead = layout.dead.iter().filter(|entry| entry.accent <= 0xffff && entry.base <= 0xffff && entry.composed <= 0xffff)
        .map(|entry| (entry.accent as u16, entry.base as u16, entry.composed as u16)).collect();
    KbdLayout { hkl, scan, chars, mod_number: XKB_MOD_NUMBER, altgr, dead }
}
