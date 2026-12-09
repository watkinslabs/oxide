// One key transition through the foreground console's keyboard mode and the
// keymap: raw encodings, held-key tracking, keymap selection from the shift
// and lock state, CapsLock on letters, then the keysym-type handler.

use super::handlers::Kbd;
use super::kbd::KbdState;
use super::uapi::{
    k, ktyp, kval, u, KG_SHIFT, KT_BRL, KT_CONS, KT_CSI, KT_CUR, KT_LATIN, KT_LETTER, KT_LOCK,
    KT_SHIFT, KT_SLOCK, KT_SPEC, KT_STORED_BASE, K_HOLE, NR_KEYS, VC_CAPSLOCK, VC_REPEAT,
};
use crate::keyboard::raw;
use crate::{K_MEDIUMRAW, K_OFF, K_RAW};

const KEY_LEFTALT: usize = 56;
const KEY_RIGHTALT: usize = 100;
const KEY_BRL_DOT1: u16 = 0x1f1;
const KEY_BRL_DOT8: u16 = 0x1f8;
const KEY_RELEASE: i32 = 0;
const KEY_AUTOREPEAT: i32 = 2;

/// Console-level effects of a keysym, applied by the console callback.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum Action {
    /// Switch to console index `n` (0-based).
    Console(u8),
    LastConsole,
    DecConsole,
    IncConsole,
    ScrollBack,
    ScrollForw,
    Boot,
    Break,
    Hold,
    Sak,
    ShowRegs,
    ShowMem,
    ShowState,
    SpawnCon,
}

/// Where translated bytes and console actions go.
pub trait Sink {
    /// `put_queue`: one byte for the foreground console's tty.
    fn put(&mut self, b: u8);
    fn action(&mut self, a: Action);
}

/// Per-event inputs the keyboard does not own.
#[derive(Copy, Clone, Debug, Default)]
pub struct Ctx {
    /// Foreground console index (0-based).
    pub fg: usize,
    /// Foreground console's DECCKM (application cursor keys).
    pub app_cursor: bool,
    /// A focused native window takes text keys; system keys still act.
    pub native_focus: bool,
    /// Monotonic milliseconds, for braille chord release timing.
    pub now_ms: u64,
}

/// `kbd_keycode`: one EV_KEY transition. # C: O(1), O(NR_KEYS) on shift recompute
/// # Ctx: keyboard event lock held, IRQs off # Sleeps: no
pub fn keycode(st: &mut KbdState, ctx: &Ctx, keycode: u16, value: i32, out: &mut impl Sink) {
    let kc = keycode as usize;
    let fg = ctx.fg;
    let down = value != KEY_RELEASE;
    st.core.rep = value == KEY_AUTOREPEAT;
    let mode = st.cons[fg].kbdmode;
    let mut raw_mode = mode == K_RAW;
    if raw_mode {
        let alt = st.key_is_down(KEY_LEFTALT) || st.key_is_down(KEY_RIGHTALT);
        let _ = raw::emulate(keycode, down, alt, &mut |b| out.put(b));
    }
    if mode == K_MEDIUMRAW {
        raw::mediumraw(keycode, down, &mut |b| out.put(b));
        raw_mode = true;
    }
    st.assign_key(kc, down);
    if st.core.rep && !st.cons[fg].mode(VC_REPEAT) { return; }

    let kb = st.cons[fg];
    let shift_final = ((st.core.shift_state | kb.slockstate as u32) ^ kb.lockstate as u32) as usize;
    let mut map = shift_final;
    // Modifier-aware cursor/CSI keys fall back to the plain map when the
    // modifier map has no entry for them; the handler encodes the modifiers.
    if shift_final != 0 && kc < NR_KEYS {
        let missing = st.tables.entry(map, kc).is_none_or(|e| e == K_HOLE);
        if missing {
            if let Some(plain) = st.tables.entry(0, kc) {
                let t = ktyp(plain);
                if t >= KT_STORED_BASE && matches!(t - KT_STORED_BASE, KT_CUR | KT_CSI) { map = 0; }
            }
        }
    }
    if st.tables.maps.get(map).is_none_or(Option::is_none) {
        st.compute_shiftstate();
        st.cons[fg].slockstate = 0;
        return;
    }
    let mut keysym = if kc < NR_KEYS {
        st.tables.entry(map, kc).unwrap_or(u(K_HOLE))
    } else if (KEY_BRL_DOT1..=KEY_BRL_DOT8).contains(&keycode) {
        u(k(KT_BRL, (keycode - KEY_BRL_DOT1 + 1) as u8))
    } else {
        return;
    };

    let ty = ktyp(keysym);
    if ty < KT_STORED_BASE {
        if down && !(raw_mode || mode == K_OFF) && !ctx.native_focus {
            Kbd { st, ctx, out }.k_unicode(keysym as u32, !down);
        }
        return;
    }
    let mut ty = ty - KT_STORED_BASE;
    if ty == KT_LETTER {
        ty = KT_LATIN;
        if st.cons[fg].led(VC_CAPSLOCK) {
            if let Some(e) = st.tables.entry(shift_final ^ (1 << KG_SHIFT), kc) { keysym = e; }
        }
    }
    if (raw_mode || mode == K_OFF) && ty != KT_SPEC && ty != KT_SHIFT { return; }
    if ctx.native_focus && !matches!(ty, KT_SPEC | KT_CONS | KT_SHIFT | KT_LOCK | KT_SLOCK) { return; }
    Kbd { st: &mut *st, ctx, out }.dispatch(ty, kval(keysym), !down);
    if ty != KT_SLOCK { st.cons[fg].slockstate = 0; }
}
