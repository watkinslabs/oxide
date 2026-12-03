//! Keyboard layouts: one `KbdLayout` per layout handle answers scan code to
//! virtual key and back, virtual key to character (with dead keys and their
//! compositions), character to virtual key, and the scan-code key names. The
//! US layout is built from `kbd_tables`; a display's layouts are built from its
//! keymap (`xkb`). Children: `translate` (TranslateMessage and ToUnicodeEx),
//! `xkb` (layouts from a display keymap), `registry` (the desktop's layouts).

use alloc::vec::Vec;
use super::kbd_tables::*;

pub const MAPVK_VK_TO_VSC: u32 = 0;
pub const MAPVK_VSC_TO_VK: u32 = 1;
pub const MAPVK_VK_TO_CHAR: u32 = 2;
pub const MAPVK_VSC_TO_VK_EX: u32 = 3;
pub const MAPVK_VK_TO_VSC_EX: u32 = 4;

const VK_SHIFT: u8 = 0x10;
const VK_CONTROL: u8 = 0x11;
const VK_MENU: u8 = 0x12;
const VK_PAUSE: u8 = 0x13;
const VK_LSHIFT: u8 = 0xa0;
const VK_RSHIFT: u8 = 0xa1;
const VK_LCONTROL: u8 = 0xa2;
const VK_RCONTROL: u8 = 0xa3;
const VK_LMENU: u8 = 0xa4;
const VK_RMENU: u8 = 0xa5;
const VK_CAPITAL: u8 = 0x14;
const VK_ESCAPE: u8 = 0x1b;
const VK_NUMLOCK: u8 = 0x90;
const VK_NUMPAD0: u32 = 0x60;
const VK_NUMPAD9: u32 = 0x69;
/// Table stride: entries 0x000..0x0ff are plain scan codes, 0x100.. are E0
/// prefixed, 0x200.. are E1 prefixed.
pub const SCAN_TABLE: usize = 0x300;
const PREFIX_E0: usize = 0x100;
const PREFIX_E1: usize = 0x200;
/// Extended-prefix bias between the packed scan code an extended key reports
/// and its table index.
const EXTENDED_BIAS: u32 = 0xdf00;
/// Scan codes a key message reports for the keys whose reported code is not
/// the one the keyboard sent: Pause reports its plain code, Right Shift and
/// Num Lock report extended ones.
const REPORTED_PAUSE: u16 = 0x045;
const REPORTED_RSHIFT: u16 = 0x136;
const REPORTED_NUMLOCK: u16 = 0x145;

/// One character a key types: its UTF-16 unit, and whether it is a dead key's
/// accent rather than a character on its own.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Typed { pub unit: u16, pub dead: bool }

/// One physical key as the input path reports it: the virtual key, and the
/// scan code the key message carries (bit 8 is the extended flag).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct KeyStroke { pub vkey: u8, pub scan: u16 }

/// One keyboard layout. `altgr` says right Alt is the level-three key, which
/// the input path reports as Control and Alt together.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KbdLayout {
    pub hkl: u64,
    pub(crate) scan: Vec<u16>,
    pub(crate) chars: Vec<VkToWchars>,
    pub(crate) mod_number: [u8; 8],
    pub(crate) altgr: bool,
    /// Dead-key compositions: accent, base, composed.
    pub(crate) dead: Vec<(u16, u16, u16)>,
}

/// The scan-code to virtual-key table of the US layout, flattened with its
/// prefix pages. # C: O(SCAN_TABLE)
pub fn scan_to_vkey_table() -> Vec<u16> {
    let mut table = alloc::vec![0u16; SCAN_TABLE];
    for (scan, entry) in VSC_TO_VK.iter().enumerate() { if *entry != VK_NONE { table[scan] = *entry; } }
    for (scan, entry) in VSC_TO_VK_E0 { if *entry & 0xff != VK_NONE { table[PREFIX_E0 + *scan as usize] = *entry; } }
    for (scan, entry) in VSC_TO_VK_E1 { if *entry & 0xff != VK_NONE { table[PREFIX_E1 + *scan as usize] = *entry; } }
    table
}

/// Left-hand virtual key a side-agnostic modifier and a numeric-pad key map
/// to before a scan-code lookup. # C: O(1)
const fn scan_lookup_key(code: u32) -> u32 {
    match code as u8 {
        VK_SHIFT => VK_LSHIFT as u32, VK_CONTROL => VK_LCONTROL as u32, VK_MENU => VK_LMENU as u32,
        0x60 => 0x2d, 0x61 => 0x23, 0x62 => 0x28, 0x63 => 0x22, 0x64 => 0x25,
        0x65 => 0x0c, 0x66 => 0x27, 0x67 => 0x24, 0x68 => 0x26, 0x69 => 0x21,
        0x6e => 0x2e,
        _ => code,
    }
}

/// Numeric-pad virtual key a navigation key becomes while Num Lock is on.
/// # C: O(1)
const fn numpad_key(vkey: u8) -> u8 {
    match vkey {
        0x2d => 0x60, 0x23 => 0x61, 0x28 => 0x62, 0x22 => 0x63, 0x25 => 0x64,
        0x0c => 0x65, 0x27 => 0x66, 0x24 => 0x67, 0x26 => 0x68, 0x21 => 0x69,
        0x2e => 0x6e,
        other => other,
    }
}

/// Modifier bits the key state holds down. # C: O(1)
fn held_bits(state: &[u8; 256]) -> u16 {
    VK_TO_BIT.iter().filter(|(vkey, _)| state[*vkey as usize] & 0x80 != 0).fold(0, |bits, (_, bit)| bits | bit)
}

/// Character column one modifier combination selects. `caps` folds the caps
/// lock into the shift bit. # C: O(1)
fn column(mod_number: &[u8; 8], state: &[u8; 256], caps: bool) -> Option<usize> {
    let mut bits = held_bits(state);
    if caps { bits |= KBD_SHIFT; }
    if bits > MAX_MOD_BITS { return None; }
    let column = mod_number[bits as usize];
    (column != SHFT_INVALID).then_some(column as usize)
}

/// Character one key types from one character table. # C: O(N_char_entries)
fn lookup(chars: &[VkToWchars], mod_number: &[u8; 8], vkey: u32, state: &[u8; 256]) -> Option<Typed> {
    let caps = state[VK_CAPITAL as usize] & 1 != 0;
    let plain = column(mod_number, state, false)?;
    let caps_column = if caps { column(mod_number, state, true)? } else { plain };
    let mut index = 0;
    while index < chars.len() {
        let entry = chars[index];
        if entry.modifications <= plain || entry.vkey as u32 != vkey { index += 1; continue; }
        // A caps-sensitive pair stores the caps-on mapping first; the entry
        // that follows carries the caps-off one.
        let entry = if entry.attributes & SGCAPS != 0 && !caps { *chars.get(index + 1)? } else { entry };
        let column = if entry.attributes & CAPLOK != 0 && entry.modifications > caps_column { caps_column } else { plain };
        let unit = entry.wch[column];
        return (unit != WCH_NONE).then_some(Typed { unit, dead: entry.dead & (1 << column) != 0 });
    }
    None
}

impl KbdLayout {
    /// The US layout under one handle. # C: O(SCAN_TABLE + N_char_entries)
    pub fn us(hkl: u64) -> Self {
        Self { hkl, scan: scan_to_vkey_table(), chars: VK_TO_WCHARS.to_vec(), mod_number: MOD_NUMBER, altgr: false, dead: Vec::new() }
    }

    /// Whether right Alt is this layout's level-three key. # C: O(1)
    pub fn altgr(&self) -> bool { self.altgr }

    /// The key one physical scan code (E0 keys carry 0x100, E1 keys 0x200)
    /// is, and the scan code its key message reports. A numeric-pad key is its
    /// digit while Num Lock is on. `None` names no key in this layout.
    /// # C: O(1)
    pub fn scan_to_key(&self, scan: u32, num_lock: bool) -> Option<KeyStroke> {
        let entry = *self.scan.get(scan as usize)?;
        let mut vkey = (entry & 0xff) as u8;
        if entry == 0 || vkey == 0 || vkey as u16 == VK_NONE { return None; }
        if entry & KBDNUMPAD != 0 && num_lock { vkey = numpad_key(vkey); }
        let scan = match (entry & 0xff) as u8 {
            VK_PAUSE => REPORTED_PAUSE, VK_RSHIFT => REPORTED_RSHIFT, VK_NUMLOCK => REPORTED_NUMLOCK,
            _ => scan as u16,
        };
        Some(KeyStroke { vkey, scan })
    }

    /// Character each virtual key types with no modifier. # C: O(N_char_entries)
    fn vkey_to_char_table(&self) -> [u16; 0x100] {
        let mut table = [0u16; 0x100];
        for entry in &self.chars { table[entry.vkey as usize] = entry.wch[0]; }
        table
    }

    /// Answer one mapping request. An unknown type answers zero, as does a
    /// request naming a key the layout does not carry. # C: O(SCAN_TABLE)
    pub fn map_virtual_key(&self, code: u32, kind: u32) -> u32 {
        match kind {
            MAPVK_VK_TO_VSC | MAPVK_VK_TO_VSC_EX => {
                let wanted = scan_lookup_key(code) as u8;
                let Some(mut found) = self.scan.iter().position(|entry| (*entry & 0xff) as u8 == wanted && *entry != 0) else { return 0; };
                if kind == MAPVK_VK_TO_VSC {
                    if found >= PREFIX_E1 { return 0; }
                    found &= 0xff;
                } else if found >= PREFIX_E0 { return found as u32 + EXTENDED_BIAS; }
                found as u32
            }
            MAPVK_VSC_TO_VK | MAPVK_VSC_TO_VK_EX => {
                let index = if code & 0xe000 != 0 { code.wrapping_sub(EXTENDED_BIAS) } else { code };
                let Some(entry) = self.scan.get(index as usize) else { return 0; };
                let vkey = (*entry & 0xff) as u8;
                if kind == MAPVK_VSC_TO_VK_EX { return vkey as u32; }
                (match vkey {
                    VK_LSHIFT | VK_RSHIFT => VK_SHIFT,
                    VK_LCONTROL | VK_RCONTROL => VK_CONTROL,
                    VK_LMENU | VK_RMENU => VK_MENU,
                    other => other,
                }) as u32
            }
            MAPVK_VK_TO_CHAR => {
                if code >= 0x100 { return 0; }
                if (b'A' as u32..=b'Z' as u32).contains(&code) { return code; }
                self.vkey_to_char_table()[code as usize] as u32
            }
            _ => 0,
        }
    }

    /// Character one virtual key types under the given key state, or `None`
    /// when the combination types none. Control without Alt, and the numeric
    /// pad digits, always read the US table. # C: O(N_char_entries)
    pub fn vkey_to_wchar(&self, vkey: u32, state: &[u8; 256]) -> Option<Typed> {
        let alt = state[VK_MENU as usize] & 0x80 != 0;
        let ctrl = state[VK_CONTROL as usize] & 0x80 != 0;
        let plain = |unit: u16| Some(Typed { unit, dead: false });
        if ctrl && alt && !self.altgr { return None; }
        if !ctrl && vkey == VK_ESCAPE as u32 { return plain(VK_ESCAPE as u16); }
        if ctrl && !alt {
            if (b'A' as u32..=b'Z' as u32).contains(&vkey) { return plain((vkey - b'A' as u32 + 1) as u16); }
            return lookup(VK_TO_WCHARS, &MOD_NUMBER, vkey, state);
        }
        if (VK_NUMPAD0..=VK_NUMPAD9).contains(&vkey) { return lookup(VK_TO_WCHARS, &MOD_NUMBER, vkey, state); }
        lookup(&self.chars, &self.mod_number, vkey, state)
    }

    /// Modifier bits that select one character column. # C: O(1)
    fn mod_bits(&self, column: usize) -> Option<u16> {
        (0..=MAX_MOD_BITS).find(|bits| self.mod_number[*bits as usize] as usize == column)
    }

    /// Virtual key and modifier bits that type one character. The high byte
    /// carries the modifier bits, the low byte the virtual key. Answers `None`
    /// when the layout types no such character. # C: O(N_char_entries)
    pub fn wchar_to_vkey(&self, chr: u16) -> Option<u16> {
        if chr == 0x001b { return Some(VK_ESCAPE as u16); }
        // A caps-on entry is reached through Caps Lock, which no modifier
        // bits name.
        for entry in self.chars.iter().filter(|entry| entry.attributes & SGCAPS == 0) {
            for column in 0..entry.modifications {
                if entry.wch[column] == WCH_NONE || entry.wch[column] != chr { continue; }
                let bits = self.mod_bits(column)?;
                return Some((bits << 8) | entry.vkey as u16);
            }
        }
        // Control characters name the letter that types them with control held.
        if (0x0001..=0x001a).contains(&chr) { return Some(0x0200 | (b'A' as u16 + chr - 1)); }
        if chr >= 0x0080 { return None; }
        Some(0)
    }

    /// The character an accent followed by a base character composes, if the
    /// layout has that composition. # C: O(N_dead)
    pub fn compose(&self, accent: u16, base: u16) -> Option<u16> {
        self.dead.iter().find(|(a, b, _)| *a == accent && *b == base).map(|(_, _, composed)| *composed)
    }

    /// Name of one key, given the packed lParam the key message carried.
    /// # C: O(SCAN_TABLE)
    pub fn key_name(&self, lparam: u32) -> Option<Vec<u16>> {
        let mut code = ((lparam >> 16) & 0x1ff) as usize;
        // A "do not care about the side" request resolves a right-hand modifier
        // back to the scan code of its left-hand twin.
        if lparam & 0x0200_0000 != 0 {
            let vkey = (self.scan[code] & 0xff) as u8;
            if matches!(vkey, VK_RSHIFT | VK_RCONTROL | VK_RMENU) {
                code = self.scan.iter().position(|entry| (*entry & 0xff) as u8 == vkey - 1).unwrap_or(code);
            }
        }
        let names = if code < PREFIX_E0 { KEY_NAMES } else { KEY_NAMES_EXT };
        if let Some((_, name)) = names.iter().find(|(vsc, _)| *vsc as usize == code & 0xff) {
            return Some(name.chars().map(|unit| unit as u16).collect());
        }
        let vkey = self.map_virtual_key((code & 0xff) as u32, MAPVK_VSC_TO_VK);
        let character = self.map_virtual_key(vkey, MAPVK_VK_TO_CHAR) as u16;
        if character == 0 { return Some(Vec::new()); }
        Some(alloc::vec![character])
    }
}

#[path = "kbd_layout/translate.rs"]
pub mod translate;
pub use translate::{to_unicode, translate, ToUnicode, Translation};
#[path = "kbd_layout/xkb.rs"]
pub mod xkb;
#[path = "kbd_layout/registry.rs"]
pub mod registry;
pub use registry::Layouts;

#[cfg(test)]
#[path = "tests/kbd_layout.rs"]
mod tests;
#[cfg(test)]
#[path = "tests/kbd_xkb.rs"]
mod xkb_tests;
