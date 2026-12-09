//! PS/2 keyboard byte stream → Linux keycode decoder (x86_64, i8042).
//! Translated mode (controller CTR XLATE on) receives set-1 codes; raw mode
//! receives the keyboard's set 2 and converts each code through the
//! controller's own translation table (`xlate`) into the same set-1 core, so
//! one keycode table serves both.
//!
//! Set-1 layout: a make code is `0x01..=0x58`; the matching break code is
//! `make | 0x80`. Extended keys are prefixed with one `0xE0` byte; Pause is
//! the `0xE1` sequence. The base-block make codes were the source of Linux's
//! `KEY_*` numbering, so for the non-extended block the Linux keycode is the
//! set-1 make code verbatim (KEY_ESC=1 … KEY_F12=0x58).
//!
//! Translated-mode ambiguity: protocol replies (`0xAA` BAT, `0xFA` ACK, …)
//! equal set-1 break codes (`0xAA` = left-Shift break). A per-code "make seen"
//! bit decides: the byte is a break only after the matching make.
//!
//! `decode_byte` is a state machine fed one port-0x60 byte at a time; it
//! returns `Some((linux_keycode, pressed))` once a full key is assembled,
//! `None` while consuming a prefix, a protocol byte or an unmapped code.

use crate::atkbd::{KBD_RET_ACK, KBD_RET_BAT};
use crate::xlate::{set2_to_set1, SET1_BREAK_BIT, SET2_BREAK};

const SCANCODE_EXTENDED: u8 = 0xE0;
const SCANCODE_PAUSE: u8 = 0xE1;
const KBD_RET_RESEND: u8 = 0xFE;
const KBD_RET_ECHO: u8 = 0xEE;
const KBD_RET_ERR: u8 = 0xFF;
const KBD_RET_ERR_SET2: u8 = 0x00;
const KBD_RET_HANJA: u8 = 0xF1;
const KBD_RET_HANGEUL: u8 = 0xF2;
/// Translated-mode bytes that are either protocol replies or set-1 breaks.
const XL_TABLE: [u8; 6] = [KBD_RET_BAT, KBD_RET_ERR, KBD_RET_ACK, KBD_RET_RESEND, KBD_RET_HANJA, KBD_RET_HANGEUL];
const SET1_CODE_MASK: u8 = 0x7F;
const SCANCODE_SET1_LAST: u8 = 0x58;
const KEY_PAUSE: u16 = 119;

pub(crate) struct Decoder {
    translated: bool,
    extended: bool,
    pause_progress: u8,
    /// Raw mode: `0xF0` seen, next code is a break.
    release: bool,
    /// Translated mode: bit i set ⇔ last non-prefixed `XL_TABLE[i] & 0x7F` was a make.
    xl_bit: u8,
}

const PAUSE_1: u8 = 1;
const PAUSE_2: u8 = 2;
const PAUSE_3: u8 = 3;
const PAUSE_4: u8 = 4;
const PAUSE_5: u8 = 5;

/// Extended (0xE0-prefixed) set-1 make code → Linux keycode. Covers the
/// grey navigation cluster, keypad Enter/slash, right Ctrl/Alt, Meta/Menu
/// and media keys. The make code here is the *low* 7 bits (break = +0x80).
/// `0` = unmapped.
const E0_KEYCODE: [u16; 0x80] = build_e0_table();

const fn build_e0_table() -> [u16; 0x80] {
    let mut t = [0u16; 0x80];
    // Linux KEY_* input-event-code values.
    t[0x1C] = 96; // KP_ENTER
    t[0x1D] = 97; // RIGHTCTRL
    t[0x35] = 98; // KPSLASH
    t[0x38] = 100; // RIGHTALT (AltGr)
    t[0x47] = 102; // HOME
    t[0x48] = 103; // UP
    t[0x49] = 104; // PAGEUP
    t[0x4B] = 105; // LEFT
    t[0x4D] = 106; // RIGHT
    t[0x4F] = 107; // END
    t[0x50] = 108; // DOWN
    t[0x51] = 109; // PAGEDOWN
    t[0x52] = 110; // INSERT
    t[0x53] = 111; // DELETE
    t[0x5B] = 125; // LEFTMETA  (Super/Win)
    t[0x5C] = 126; // RIGHTMETA
    t[0x5D] = 127; // COMPOSE / Menu
    // Common media / ACPI keys (best-effort; harmless if the keymap
    // has no entry — translate() returns Out::NONE).
    t[0x10] = 165; // PREVIOUSSONG
    t[0x19] = 163; // NEXTSONG
    t[0x20] = 113; // MUTE
    t[0x22] = 164; // PLAYPAUSE
    t[0x24] = 166; // STOPCD
    t[0x2E] = 114; // VOLUMEDOWN
    t[0x30] = 115; // VOLUMEUP
    t
}

/// Index of `byte` in `XL_TABLE`. # C: O(1)
fn xl_index(byte: u8) -> Option<usize> { XL_TABLE.iter().position(|&b| b == byte) }

impl Decoder {
    /// Decoder for a translated (set-1) or raw (set-2) stream. # C: O(1)
    pub(crate) fn new(translated: bool) -> Self {
        Self { translated, extended: false, pause_progress: 0, release: false, xl_bit: 0 }
    }

    /// A prefix sequence is in progress. # C: O(1)
    fn emul(&self) -> bool { self.extended || self.pause_progress != 0 }

    /// Record make/break of the codes sharing a value with a protocol reply. # C: O(1)
    fn update_xl_bit(&mut self, byte: u8) {
        if let Some(i) = XL_TABLE.iter().position(|&b| (b ^ byte) & SET1_CODE_MASK == 0) {
            if byte & SET1_BREAK_BIT != 0 { self.xl_bit &= !(1 << i); } else { self.xl_bit |= 1 << i; }
        }
    }

    /// Drop any partial sequence after a protocol byte. # C: O(1)
    fn reset_sequence(&mut self) {
        self.extended = false;
        self.pause_progress = 0;
        self.release = false;
    }

    /// Feed one byte from the i8042 data port. # C: O(1)
    pub(crate) fn decode_byte(&mut self, byte: u8) -> Option<(u16, bool)> {
        if self.translated { self.decode_translated(byte) } else { self.decode_raw(byte) }
    }

    /// Set-1 stream from a translating controller. # C: O(1)
    fn decode_translated(&mut self, byte: u8) -> Option<(u16, bool)> {
        if byte != SCANCODE_EXTENDED && byte != SCANCODE_PAUSE && !self.emul() {
            let protocol = xl_index(byte).is_some_and(|i| self.xl_bit & (1 << i) == 0);
            self.update_xl_bit(byte);
            if protocol { return None; }
        }
        self.decode_set1(byte)
    }

    /// Set-2 stream from a non-translating controller. # C: O(1)
    fn decode_raw(&mut self, byte: u8) -> Option<(u16, bool)> {
        match byte {
            SCANCODE_EXTENDED | SCANCODE_PAUSE => self.decode_set1(byte),
            SET2_BREAK => { self.release = true; None }
            KBD_RET_ACK | KBD_RET_RESEND | KBD_RET_BAT | KBD_RET_ECHO | KBD_RET_ERR | KBD_RET_ERR_SET2 => {
                self.reset_sequence();
                None
            }
            _ => {
                let brk = if core::mem::take(&mut self.release) { SET1_BREAK_BIT } else { 0 };
                let Some(code) = set2_to_set1(byte) else { self.reset_sequence(); return None; };
                self.decode_set1(code | brk)
            }
        }
    }

    fn decode_pause(&mut self, byte: u8) -> Option<Option<(u16, bool)>> {
        let state = self.pause_progress;
        let next = match (state, byte) {
            (PAUSE_1, 0x1d) => Some((PAUSE_2, None)),
            (PAUSE_2, 0x45) => Some((PAUSE_3, Some((KEY_PAUSE, true)))),
            (PAUSE_3, SCANCODE_PAUSE) => Some((PAUSE_4, None)),
            (PAUSE_4, 0x9d) => Some((PAUSE_5, None)),
            (PAUSE_5, 0xc5) => Some((0, Some((KEY_PAUSE, false)))),
            _ => None,
        };
        if let Some((state, event)) = next {
            self.pause_progress = state;
            return Some(event);
        }
        self.pause_progress = 0;
        None
    }

    /// Set-1 core: prefixes, Pause sequence, base and extended blocks. # C: O(1)
    fn decode_set1(&mut self, byte: u8) -> Option<(u16, bool)> {
        if self.pause_progress != 0 {
            if let Some(event) = self.decode_pause(byte) { return event; }
        }
        match byte {
            SCANCODE_EXTENDED => {
                self.extended = true;
                None
            }
            SCANCODE_PAUSE => {
                self.pause_progress = PAUSE_1;
                None
            }
            _ => {
                let pressed = byte & SET1_BREAK_BIT == 0;
                let code = byte & SET1_CODE_MASK;
                if core::mem::take(&mut self.extended) {
                    let kc = E0_KEYCODE[code as usize];
                    if kc == 0 {
                        return None;
                    }
                    Some((kc, pressed))
                } else {
                    // Base block: Linux keycode == set-1 make code. Valid range
                    // is 0x01..=0x58 (1..=88); anything above is unmapped here.
                    if code == 0 || code > SCANCODE_SET1_LAST {
                        return None;
                    }
                    Some((code as u16, pressed))
                }
            }
        }
    }
}

#[cfg(test)]
#[path = "tests/scancode.rs"]
mod tests;
