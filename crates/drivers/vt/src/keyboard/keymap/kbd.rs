// Keyboard state owned by the VT keyboard: the keymap tables, the
// per-console `kbd_struct`, and the global shift/dead-key/keypad state. One
// instance lives behind the keyboard event lock (`state.rs`).

extern crate alloc;

use alloc::boxed::Box;
use alloc::vec::Vec;

use super::defkeymap::{DEFAULT_ACCENTS, DEFAULT_FUNCS, DEFAULT_MAPS, DEFAULT_MAP_IDS};
use super::uapi::{
    ktyp, kval, u, KG_SHIFT, KT_SHIFT, KT_SLOCK, K_CAPSSHIFT, MAX_NR_FUNC, MAX_NR_KEYMAPS, NR_KEYS,
    NR_SHIFT, VC_APPLIC, VC_CRLF, VC_META, VC_REPEAT,
};
use crate::{K_UNICODE, MAX_NR_CONSOLES};

/// Keycode bitmap span (`KEY_CNT`).
pub const KEY_CNT: usize = 0x300;
const KEY_WORDS: usize = KEY_CNT / 64;

/// One keymap: the compiled-in default (index into `DEFAULT_MAPS`) or an
/// owned copy. Writing a default copies it first; contents are identical.
pub enum MapRef {
    Default(u8),
    Owned(Box<[u16; NR_KEYS]>),
}

impl MapRef {
    /// # C: O(1)
    pub fn get(&self) -> &[u16; NR_KEYS] {
        match self { Self::Default(i) => &DEFAULT_MAPS[*i as usize], Self::Owned(b) => b }
    }

    /// # C: O(NR_KEYS) on first write to a default map, else O(1)
    pub fn make_mut(&mut self) -> &mut [u16; NR_KEYS] {
        if let Self::Default(i) = *self { *self = Self::Owned(Box::new(DEFAULT_MAPS[i as usize])); }
        match self { Self::Owned(b) => b, Self::Default(_) => unreachable!() }
    }
}

/// One function-key string: compiled-in default or owned replacement.
pub enum FuncRef {
    Default(u8),
    Owned(Box<[u8]>),
}

impl FuncRef {
    /// # C: O(1)
    pub fn bytes(&self) -> &[u8] {
        match self { Self::Default(i) => DEFAULT_FUNCS[*i as usize].1, Self::Owned(b) => b }
    }
}

/// `struct kbdiacruc`.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct Diacr { pub diacr: u32, pub base: u32, pub result: u32 }

pub struct Tables {
    pub maps: [Option<MapRef>; MAX_NR_KEYMAPS],
    pub keymap_count: usize,
    pub funcs: [Option<FuncRef>; MAX_NR_FUNC],
    /// `None` = the compiled-in compose table.
    pub accents: Option<Vec<Diacr>>,
}

impl Tables {
    /// Slots start empty, so the replaced values own nothing.
    const fn new() -> Self {
        let mut maps = [const { None }; MAX_NR_KEYMAPS];
        let mut i = 0;
        while i < DEFAULT_MAP_IDS.len() { core::mem::forget(core::mem::replace(&mut maps[DEFAULT_MAP_IDS[i]], Some(MapRef::Default(i as u8)))); i += 1; }
        let mut funcs = [const { None }; MAX_NR_FUNC];
        let mut f = 0;
        while f < DEFAULT_FUNCS.len() { core::mem::forget(core::mem::replace(&mut funcs[DEFAULT_FUNCS[f].0 as usize], Some(FuncRef::Default(f as u8)))); f += 1; }
        Self { maps, keymap_count: DEFAULT_MAP_IDS.len(), funcs, accents: None }
    }

    /// Stored entry of `map[idx]`, `None` when the map is unallocated. # C: O(1)
    pub fn entry(&self, map: usize, idx: usize) -> Option<u16> {
        self.maps.get(map)?.as_ref().map(|m| m.get()[idx])
    }

    /// # C: O(1)
    pub fn func(&self, n: u8) -> Option<&[u8]> { self.funcs[n as usize].as_ref().map(FuncRef::bytes) }

    /// # C: O(accents)
    pub fn accent_len(&self) -> usize {
        self.accents.as_ref().map_or(DEFAULT_ACCENTS.len(), Vec::len)
    }

    /// # C: O(1)
    pub fn accent(&self, i: usize) -> Diacr {
        match &self.accents {
            Some(v) => v[i],
            None => {
                let (d, b, r) = DEFAULT_ACCENTS[i];
                Diacr { diacr: d as u32, base: b as u32, result: r as u32 }
            }
        }
    }
}

/// `kbd_struct`, one per console.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct KbdStruct {
    pub lockstate: u8,
    pub slockstate: u8,
    /// `LED_SHOW_IOCTL` when set: LEDs show `ledioctl`, not the flags.
    pub led_show_ioctl: bool,
    pub ledflagstate: u8,
    pub default_ledflagstate: u8,
    /// `K_RAW`/`K_XLATE`/`K_MEDIUMRAW`/`K_UNICODE`/`K_OFF`.
    pub kbdmode: u32,
    pub modeflags: u8,
}

impl KbdStruct {
    pub const DEFAULT: Self = Self {
        lockstate: 0, slockstate: 0, led_show_ioctl: false, ledflagstate: 0, default_ledflagstate: 0,
        kbdmode: K_UNICODE, modeflags: (1 << VC_REPEAT) | (1 << VC_META),
    };

    /// # C: O(1)
    pub fn mode(&self, bit: u8) -> bool { self.modeflags & (1 << bit) != 0 }
    /// # C: O(1)
    pub fn led(&self, bit: u8) -> bool { self.ledflagstate & (1 << bit) != 0 }
    /// # C: O(1)
    pub fn chg_led(&mut self, bit: u8) { self.ledflagstate ^= 1 << bit; }
    /// # C: O(1)
    pub fn set_led(&mut self, bit: u8, on: bool) {
        if on { self.ledflagstate |= 1 << bit } else { self.ledflagstate &= !(1 << bit) }
    }
    /// # C: O(1)
    pub fn set_mode(&mut self, bit: u8, on: bool) {
        if on { self.modeflags |= 1 << bit } else { self.modeflags &= !(1 << bit) }
    }
}

/// Braille chord assembly state.
#[derive(Copy, Clone, Default)]
pub struct Brl { pub pressed: u32, pub committing: u32, pub release_start_ms: u64, pub chords: u32, pub committed: u32 }

/// Keyboard-global state (shared by every console).
pub struct Core {
    pub key_down: [u64; KEY_WORDS],
    pub shift_down: [u8; NR_SHIFT],
    pub shift_state: u32,
    pub dead_key_next: bool,
    pub npadch_active: bool,
    pub npadch_value: u32,
    pub diacr: u32,
    pub rep: bool,
    pub ledioctl: u8,
    pub brl: Brl,
}

pub struct KbdState {
    pub tables: Tables,
    pub cons: [KbdStruct; MAX_NR_CONSOLES],
    pub core: Core,
}

impl KbdState {
    /// Compiled-in tables, default consoles, nothing held. # C: O(1)
    pub const fn new() -> Self {
        Self {
            tables: Tables::new(),
            cons: [KbdStruct::DEFAULT; MAX_NR_CONSOLES],
            core: Core {
                key_down: [0; KEY_WORDS], shift_down: [0; NR_SHIFT], shift_state: 0,
                dead_key_next: false, npadch_active: false, npadch_value: 0, diacr: 0, rep: false,
                ledioctl: 0, brl: Brl { pressed: 0, committing: 0, release_start_ms: 0, chords: 0, committed: 0 },
            },
        }
    }

    /// # C: O(1)
    pub fn key_is_down(&self, kc: usize) -> bool {
        kc < KEY_CNT && self.core.key_down[kc / 64] & (1 << (kc % 64)) != 0
    }

    /// # C: O(1)
    pub fn assign_key(&mut self, kc: usize, down: bool) {
        if kc >= KEY_CNT { return; }
        let bit = 1u64 << (kc % 64);
        if down { self.core.key_down[kc / 64] |= bit } else { self.core.key_down[kc / 64] &= !bit }
    }

    /// Recompute `shift_down`/`shift_state` from the held keys under the plain
    /// map (`do_compute_shiftstate`). # C: O(NR_KEYS)
    pub fn compute_shiftstate(&mut self) {
        self.core.shift_state = 0;
        self.core.shift_down = [0; NR_SHIFT];
        for kc in 0..NR_KEYS {
            if !self.key_is_down(kc) { continue; }
            let Some(stored) = self.tables.entry(0, kc) else { continue };
            let sym = u(stored);
            if ktyp(sym) != KT_SHIFT && ktyp(sym) != KT_SLOCK { continue; }
            let mut val = kval(sym);
            if val == kval(K_CAPSSHIFT) { val = KG_SHIFT; }
            let Some(d) = self.core.shift_down.get_mut(val as usize) else { continue };
            *d = d.saturating_add(1);
            self.core.shift_state |= 1 << val;
        }
    }

    /// LEDs shown for console `c` (`getleds`) plus its lock state in bits 8..15.
    /// # C: O(1)
    pub fn leds(&self, c: usize) -> u32 {
        let kb = &self.cons[c];
        let shown = if kb.led_show_ioctl { self.core.ledioctl } else { kb.ledflagstate };
        shown as u32 | (kb.lockstate as u32) << 8
    }

    /// Console reset (`vt_reset_keyboard` + `vt_reset_unicode`). # C: O(1)
    pub fn reset_console(&mut self, c: usize) {
        let kb = &mut self.cons[c];
        kb.set_mode(VC_REPEAT, true);
        kb.set_mode(VC_APPLIC, false);
        kb.set_mode(VC_CRLF, false);
        kb.lockstate = 0;
        kb.slockstate = 0;
        kb.led_show_ioctl = false;
        kb.ledflagstate = kb.default_ledflagstate;
        kb.kbdmode = KbdStruct::DEFAULT.kbdmode;
    }
}

impl Default for KbdState {
    fn default() -> Self { Self::new() }
}
