// Keysym-type handlers (`k_*`) and the special-function handlers (`fn_*`)
// they reach through `KT_SPEC`. Text goes to the sink as UTF-8 in
// `K_UNICODE` and as one 8-bit byte in `K_XLATE`.

use super::kbd::KbdState;
use super::translate::{Action, Ctx, Sink};
use super::uapi::{
    func, kval, pad, spec, BRL_UC_ROW, KG_ALT, KG_CTRL, KG_SHIFT, KT_ASCII, KT_BRL, KT_CONS, KT_CSI,
    KT_CUR, KT_DEAD, KT_DEAD2, KT_FN, KT_LATIN, KT_LETTER, KT_LOCK, KT_META, KT_PAD, KT_SHIFT,
    KT_SLOCK, KT_SPEC, K_CAPSSHIFT, NR_FN_HANDLERS, VC_APPLIC, VC_CAPSLOCK, VC_CRLF, VC_META,
    VC_NUMLOCK,
};
use crate::{K_MEDIUMRAW, K_OFF, K_RAW, K_UNICODE};

const ESC: u8 = 0x1b;
const CR: u8 = b'\r';
const LF: u8 = b'\n';
const META_BIT: u8 = 0x80;
const DEC_BASE: u32 = 10;
const HEX_BASE: u32 = 16;
const BRL_DOTS: u8 = 8;
/// Braille chord release window (ms) and chords per pattern.
const BRL_TIMEOUT_MS: u64 = 300;
const BRL_NBCHORDS: u32 = 1;
const SURROGATES: core::ops::Range<u32> = 0xd800..0xe000;
const NONCHAR_FFFF: u32 = 0xffff;
const UNICODE_END: u32 = 0x11_0000;
/// Identity user map: a direct-to-font entry `0xf0XX` names byte `XX`.
const DIRECT_FONT: u32 = 0xf000;
const BYTE_RANGE: u32 = 0x100;

const CUR_CHARS: [u8; 4] = *b"BDCA";
const PAD_CHARS: [u8; 21] = *b"0123456789+-*/\r,.?()#";
const PAD_APP: [u8; 21] = *b"pqrstuvwxylSRQMnnmPQS";
/// Legacy `KT_DEAD` values -> the diacritic character they compose with.
const RET_DIACR: [u8; 27] = *b"`'^~\",_U.*=cki#o!?+-)(:n;$@";

/// The default (identity) user map, both directions.
fn uni_to_8bit(uni: u32) -> Option<u8> {
    if uni < BYTE_RANGE { return Some(uni as u8); }
    if uni & !0xff == DIRECT_FONT { return Some((uni & 0xff) as u8); }
    None
}

/// One handler invocation over the keyboard state.
pub(super) struct Kbd<'a, S: Sink> {
    pub st: &'a mut KbdState,
    pub ctx: &'a Ctx,
    pub out: &'a mut S,
}

impl<S: Sink> Kbd<'_, S> {
    fn kb(&mut self) -> &mut super::kbd::KbdStruct { &mut self.st.cons[self.ctx.fg] }
    fn mode(&self) -> u32 { self.st.cons[self.ctx.fg].kbdmode }
    fn puts(&mut self, s: &[u8]) { for &b in s { self.out.put(b); } }
    fn applkey(&mut self, key: u8, app: bool) { self.puts(&[ESC, if app { b'O' } else { b'[' }, key]); }

    fn to_utf8(&mut self, c: u32) {
        if c < 0x80 { self.out.put(c as u8); }
        else if c < 0x800 { self.puts(&[0xc0 | (c >> 6) as u8, 0x80 | (c & 0x3f) as u8]); }
        else if c < 0x1_0000 {
            if SURROGATES.contains(&c) || c == NONCHAR_FFFF { return; }
            self.puts(&[0xe0 | (c >> 12) as u8, 0x80 | ((c >> 6) & 0x3f) as u8, 0x80 | (c & 0x3f) as u8]);
        } else if c < UNICODE_END {
            self.puts(&[0xf0 | (c >> 18) as u8, 0x80 | ((c >> 12) & 0x3f) as u8,
                        0x80 | ((c >> 6) & 0x3f) as u8, 0x80 | (c & 0x3f) as u8]);
        }
    }

    fn put_utf8(&mut self, v: u32) {
        if self.mode() == K_UNICODE { self.to_utf8(v); }
        else if let Some(c) = uni_to_8bit(v) { self.out.put(c); }
    }

    /// Dispatch by keysym type (`k_handler[]`). # C: O(1) except accent scans
    pub fn dispatch(&mut self, ty: u8, v: u8, up: bool) {
        match ty {
            KT_LATIN => self.k_unicode(v as u32, up),
            KT_FN => self.k_fn(v, up),
            KT_SPEC => self.k_spec(v, up),
            KT_PAD => self.k_pad(v, up),
            KT_DEAD => if let Some(&d) = RET_DIACR.get(v as usize) { self.k_deadunicode(d as u32, up) },
            KT_CONS => if !up { self.out.action(Action::Console(v)) },
            KT_CUR => self.k_cur(v, up),
            KT_SHIFT => self.k_shift(v, up),
            KT_META => self.k_meta(v, up),
            KT_ASCII => self.k_ascii(v, up),
            KT_LOCK => if !(up || self.st.core.rep) { self.kb().lockstate ^= bit8(v) },
            KT_LETTER => {}
            KT_SLOCK => self.k_slock(v, up),
            KT_DEAD2 => self.k_deadunicode(v as u32, up),
            KT_BRL => self.k_brl(v, up),
            KT_CSI => self.k_csi(v, up),
            _ => {}
        }
    }

    fn handle_diacr(&mut self, ch: u32) -> u32 {
        let d = self.st.core.diacr;
        self.st.core.diacr = 0;
        if d & !0xff == BRL_UC_ROW {
            if ch & !0xff == BRL_UC_ROW { return d | ch; }
        } else {
            for i in 0..self.st.tables.accent_len() {
                let a = self.st.tables.accent(i);
                if a.diacr == d && a.base == ch { return a.result; }
            }
        }
        if ch == b' ' as u32 || ch == BRL_UC_ROW || ch == d { return d; }
        self.put_utf8(d);
        ch
    }

    /// Text keysym: dead-key composition, then the queue. # C: O(accents)
    pub fn k_unicode(&mut self, mut v: u32, up: bool) {
        if up { return; }
        if self.st.core.diacr != 0 { v = self.handle_diacr(v); }
        if self.st.core.dead_key_next {
            self.st.core.dead_key_next = false;
            self.st.core.diacr = v;
            return;
        }
        self.put_utf8(v);
    }

    fn k_deadunicode(&mut self, v: u32, up: bool) {
        if up { return; }
        self.st.core.diacr = if self.st.core.diacr != 0 { self.handle_diacr(v) } else { v };
    }

    fn k_fn(&mut self, v: u8, up: bool) {
        if up { return; }
        let Kbd { st, out, .. } = self;
        if let Some(s) = st.tables.func(v) { for &b in s { out.put(b); } }
    }

    /// xterm modifier parameter: 1 + Shift + 2*Alt + 4*Ctrl.
    fn csi_mod(&self) -> u8 {
        let s = self.st.core.shift_state;
        1 + (s >> KG_SHIFT & 1) as u8 + 2 * (s >> KG_ALT & 1) as u8 + 4 * (s >> KG_CTRL & 1) as u8
    }

    fn k_cur(&mut self, v: u8, up: bool) {
        if up { return; }
        let Some(&c) = CUR_CHARS.get(v as usize) else { return };
        let m = self.csi_mod();
        if m > 1 { self.puts(&[ESC, b'[', b'1', b';', b'0' + m, c]); }
        else { self.applkey(c, self.ctx.app_cursor); }
    }

    fn k_csi(&mut self, v: u8, up: bool) {
        if up { return; }
        let m = self.csi_mod();
        self.puts(&[ESC, b'[']);
        if v >= 10 { self.out.put(b'0' + v / 10); }
        self.out.put(b'0' + v % 10);
        if m > 1 { self.puts(&[b';', b'0' + m]); }
        self.out.put(b'~');
    }

    fn k_pad(&mut self, v: u8, up: bool) {
        if up { return; }
        let applic = self.kb().mode(VC_APPLIC);
        if applic && self.st.core.shift_down[KG_SHIFT as usize] == 0 {
            if let Some(&c) = PAD_APP.get(v as usize) { self.applkey(c, true); }
            return;
        }
        if !self.kb().led(VC_NUMLOCK) {
            match v {
                pad::COMMA | pad::DOT => return self.k_fn(func::REMOVE, false),
                pad::P0 => return self.k_fn(func::INSERT, false),
                pad::P1 => return self.k_fn(func::SELECT, false),
                pad::P2 => return self.k_cur(super::uapi::cur::DOWN, false),
                pad::P3 => return self.k_fn(func::PGDN, false),
                pad::P4 => return self.k_cur(super::uapi::cur::LEFT, false),
                pad::P6 => return self.k_cur(super::uapi::cur::RIGHT, false),
                pad::P7 => return self.k_fn(func::FIND, false),
                pad::P8 => return self.k_cur(super::uapi::cur::UP, false),
                pad::P9 => return self.k_fn(func::PGUP, false),
                pad::P5 => return self.applkey(b'G', applic),
                _ => {}
            }
        }
        let Some(&c) = PAD_CHARS.get(v as usize) else { return };
        self.out.put(c);
        if v == pad::ENTER && self.kb().mode(VC_CRLF) { self.out.put(LF); }
    }

    fn k_shift(&mut self, mut v: u8, up: bool) {
        let old = self.st.core.shift_state;
        if self.st.core.rep { return; }
        if v == kval(K_CAPSSHIFT) {
            v = KG_SHIFT;
            if !up { self.kb().set_led(VC_CAPSLOCK, false); }
        }
        let Some(d) = self.st.core.shift_down.get_mut(v as usize) else { return };
        if up { *d = d.saturating_sub(1); } else { *d = d.wrapping_add(1); }
        if *d != 0 { self.st.core.shift_state |= 1 << v; } else { self.st.core.shift_state &= !(1 << v); }
        if up && self.st.core.shift_state != old && self.st.core.npadch_active {
            let n = self.st.core.npadch_value;
            if self.mode() == K_UNICODE { self.to_utf8(n); } else { self.out.put(n as u8); }
            self.st.core.npadch_active = false;
        }
    }

    fn k_meta(&mut self, v: u8, up: bool) {
        if up { return; }
        if self.kb().mode(VC_META) { self.puts(&[ESC, v]); } else { self.out.put(v | META_BIT); }
    }

    fn k_ascii(&mut self, v: u8, up: bool) {
        if up { return; }
        let (digit, base) = if v < 10 { (v as u32, DEC_BASE) } else { ((v - 10) as u32, HEX_BASE) };
        let core = &mut self.st.core;
        if !core.npadch_active { core.npadch_value = 0; core.npadch_active = true; }
        core.npadch_value = core.npadch_value.wrapping_mul(base).wrapping_add(digit);
    }

    fn k_slock(&mut self, v: u8, up: bool) {
        self.k_shift(v, up);
        if up || self.st.core.rep { return; }
        self.kb().slockstate ^= bit8(v);
        let kb = *self.kb();
        if self.st.tables.maps[(kb.lockstate ^ kb.slockstate) as usize].is_none() {
            self.kb().slockstate = bit8(v);
        }
    }

    fn k_brl(&mut self, v: u8, up: bool) {
        if self.mode() != K_UNICODE { return; }
        if v == 0 { return self.k_unicode(BRL_UC_ROW, up); }
        if v > BRL_DOTS { return; }
        let now = self.ctx.now_ms;
        let dot = 1u32 << (v - 1);
        let b = &mut self.st.core.brl;
        if !up {
            b.pressed |= dot;
        } else {
            if b.committing == 0 || now > b.release_start_ms + BRL_TIMEOUT_MS {
                b.committing = b.pressed;
                b.release_start_ms = now;
            }
            b.pressed &= !dot;
            if b.pressed == 0 && b.committing != 0 {
                let c = b.committing;
                b.committing = 0;
                self.brl_commit(c);
            }
        }
    }

    fn brl_commit(&mut self, pattern: u32) {
        let b = &mut self.st.core.brl;
        b.committed |= pattern;
        b.chords += 1;
        if b.chords == BRL_NBCHORDS {
            let c = b.committed;
            b.chords = 0;
            b.committed = 0;
            self.k_unicode(BRL_UC_ROW | c, false);
        }
    }

    fn k_spec(&mut self, v: u8, up: bool) {
        if up || v >= NR_FN_HANDLERS { return; }
        if matches!(self.mode(), K_RAW | K_MEDIUMRAW | K_OFF) && v != spec::SAK { return; }
        let rep = self.st.core.rep;
        match v {
            spec::NULL => self.st.compute_shiftstate(),
            spec::ENTER => {
                let d = self.st.core.diacr;
                if d != 0 { self.put_utf8(d); self.st.core.diacr = 0; }
                self.out.put(CR);
                if self.kb().mode(VC_CRLF) { self.out.put(LF); }
            }
            spec::SH_REGS => self.out.action(Action::ShowRegs),
            spec::SH_MEM => self.out.action(Action::ShowMem),
            spec::SH_STAT => self.out.action(Action::ShowState),
            spec::BREAK => self.out.action(Action::Break),
            spec::CONS => self.out.action(Action::LastConsole),
            spec::CAPS => if !rep { self.kb().chg_led(VC_CAPSLOCK) },
            spec::NUM => {
                if self.kb().mode(VC_APPLIC) { self.applkey(b'P', true); }
                else if !rep { self.kb().chg_led(VC_NUMLOCK); }
            }
            spec::HOLD => if !rep { self.out.action(Action::Hold) },
            spec::SCROLLFORW => self.out.action(Action::ScrollForw),
            spec::SCROLLBACK => self.out.action(Action::ScrollBack),
            spec::BOOT => self.out.action(Action::Boot),
            spec::CAPSON => if !rep { self.kb().set_led(VC_CAPSLOCK, true) },
            spec::COMPOSE => self.st.core.dead_key_next = true,
            spec::SAK => self.out.action(Action::Sak),
            spec::DECRCONSOLE => self.out.action(Action::DecConsole),
            spec::INCRCONSOLE => self.out.action(Action::IncConsole),
            spec::SPAWNCONSOLE => self.out.action(Action::SpawnCon),
            spec::BARENUMLOCK => if !rep { self.kb().chg_led(VC_NUMLOCK) },
            _ => {}
        }
    }
}

/// `1 << v` truncated to a byte, as the 8-bit lock fields take it.
fn bit8(v: u8) -> u8 { 1u32.checked_shl(v as u32).unwrap_or(0) as u8 }
