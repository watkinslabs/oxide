// KD* keyboard-table and keyboard-mode operations over the keyboard state.
// Each function takes the caller's permission facts and performs the checks
// in the order the ioctl contract defines; user-memory access stays with the
// syscall shim, reached through the `fetch` closures at the point the
// contract reads it.

extern crate alloc;

use alloc::boxed::Box;
use alloc::vec::Vec;

use super::kbd::{Diacr, FuncRef, KbdState, MapRef};
use super::uapi::{
    ktyp, kval, u, KBLED_MASK, KB_STRING_LEN, KT_ASCII, KT_BRL, KT_CONS, KT_CSI, KT_CUR, KT_DEAD,
    KT_DEAD2, KT_FN, KT_LATIN, KT_LETTER, KT_LOCK, KT_META, KT_PAD, KT_SHIFT, KT_SLOCK, KT_SPEC,
    K_ALLOCATED, K_ESCPREFIX, K_HOLE, K_METABIT, K_NOSUCHMAP, K_SAK, LED_DEFAULT_SHIFT,
    LED_FLAG_MASK, LED_IOCTL_MASK, MAX_CSI_VAL, MAX_CUR_VAL, MAX_DIACR, MAX_NR_OF_USER_KEYMAPS,
    NR_ASCII, NR_BRL, NR_DEAD, NR_FN_HANDLERS, NR_KEYS, NR_LOCK, NR_PAD, NR_SHIFT, NR_TYPES,
    VC_META,
};
use crate::{K_MEDIUMRAW, K_OFF, K_RAW, K_UNICODE, K_XLATE};

/// Failure of a keyboard ioctl; the shim maps each to its errno.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum KbdErr { Perm, Inval, NoSpc, Fault }

pub type KbdResult<T> = Result<T, KbdErr>;

/// Capability facts the table ioctls consult.
#[derive(Copy, Clone, Debug, Default)]
pub struct Caps {
    /// Caller owns this tty or holds `CAP_SYS_TTY_CONFIG`.
    pub perm: bool,
    pub tty_config: bool,
    pub sys_resource: bool,
    pub sys_admin: bool,
}

/// Highest value each keysym type accepts.
const fn max_val(t: u8) -> u8 {
    match t {
        KT_LATIN | KT_CONS | KT_META | KT_LETTER | KT_DEAD2 => u8::MAX,
        KT_FN => u8::MAX,
        KT_SPEC => NR_FN_HANDLERS - 1,
        KT_PAD => NR_PAD - 1,
        KT_DEAD => NR_DEAD - 1,
        KT_CUR => MAX_CUR_VAL,
        KT_SHIFT => NR_SHIFT as u8 - 1,
        KT_ASCII => NR_ASCII - 1,
        KT_LOCK | KT_SLOCK => NR_LOCK - 1,
        KT_BRL => NR_BRL - 1,
        KT_CSI => MAX_CSI_VAL,
        _ => 0,
    }
}

/// `KDGKBENT`. # C: O(1)
pub fn kdgkbent(st: &KbdState, console: usize, table: u8, index: u8) -> u16 {
    match st.tables.entry(table as usize, index as usize) {
        Some(stored) => {
            let val = u(stored);
            if st.cons[console].kbdmode != K_UNICODE && ktyp(val) >= NR_TYPES { K_HOLE } else { val }
        }
        None => if index != 0 { K_HOLE } else { K_NOSUCHMAP },
    }
}

/// `KDSKBENT`. `spare` is a preallocated table used if the write needs one.
/// # C: O(NR_KEYS) when a map is created or copied, else O(1), plus
/// O(NR_KEYS) shift recompute on a plain-map modifier change
pub fn kdskbent(st: &mut KbdState, console: usize, table: u8, index: u8, val: u16, caps: Caps,
                spare: Box<[u16; NR_KEYS]>) -> KbdResult<()> {
    if !caps.perm || !caps.tty_config { return Err(KbdErr::Perm); }
    let map = table as usize;
    let idx = index as usize;
    if idx == 0 && val == K_NOSUCHMAP {
        let Some(slot) = st.tables.maps.get_mut(map) else { return Ok(()) };
        if map != 0 {
            if let Some(m) = slot.take() {
                if m.get()[0] == u(K_ALLOCATED) { st.tables.keymap_count -= 1; }
            }
        }
        return Ok(());
    }
    if ktyp(val) < NR_TYPES {
        if kval(val) > max_val(ktyp(val)) { return Err(KbdErr::Inval); }
    } else if st.cons[console].kbdmode != K_UNICODE {
        return Err(KbdErr::Inval);
    }
    if idx == 0 { return Ok(()); }
    if st.tables.maps[map].is_none() {
        if st.tables.keymap_count >= MAX_NR_OF_USER_KEYMAPS && !caps.sys_resource { return Err(KbdErr::Perm); }
        let mut fresh = spare;
        fresh.fill(u(K_HOLE));
        fresh[0] = u(K_ALLOCATED);
        st.tables.maps[map] = Some(MapRef::Owned(fresh));
        st.tables.keymap_count += 1;
    }
    let old = u(st.tables.entry(map, idx).unwrap_or(u(K_HOLE)));
    if val == old { return Ok(()); }
    if (old == K_SAK || val == K_SAK) && !caps.sys_admin { return Err(KbdErr::Perm); }
    if let Some(m) = st.tables.maps[map].as_mut() { m.make_mut()[idx] = u(val); }
    if map == 0 && (ktyp(old) == KT_SHIFT || ktyp(val) == KT_SHIFT) { st.compute_shiftstate(); }
    Ok(())
}

/// `KDGKBSENT`: NUL-terminated copy into `buf`; returns bytes to copy out
/// (string plus NUL). # C: O(len)
pub fn kdgkbsent(st: &KbdState, func: u8, buf: &mut [u8; KB_STRING_LEN]) -> KbdResult<usize> {
    let s = st.tables.func(func).unwrap_or(&[]);
    if s.len() >= KB_STRING_LEN { return Err(KbdErr::NoSpc); }
    buf[..s.len()].copy_from_slice(s);
    buf[s.len()] = 0;
    Ok(s.len() + 1)
}

/// `KDSKBSENT` permission gate, checked before the string is read.
/// # C: O(1)
pub fn kdskbsent_perm(caps: Caps) -> KbdResult<()> {
    if !caps.perm || !caps.tty_config { Err(KbdErr::Perm) } else { Ok(()) }
}

/// `KDSKBSENT` store of an already-fetched string (no NUL). # C: O(1)
pub fn kdskbsent_set(st: &mut KbdState, func: u8, s: Box<[u8]>) -> Option<FuncRef> {
    st.tables.funcs[func as usize].replace(FuncRef::Owned(s))
}

/// `KDGKBDIACR`: 8-bit view of the accent table (`0xff` where a codepoint has
/// no byte under the user map). # C: O(MAX_DIACR)
pub fn kdgkbdiacr(st: &KbdState, out: &mut Vec<[u8; 3]>) {
    let b = |c: u32| -> u8 { if c < 0x100 { c as u8 } else if c & !0xff == 0xf000 { c as u8 } else { u8::MAX } };
    for i in 0..st.tables.accent_len() {
        let a = st.tables.accent(i);
        out.push([b(a.diacr), b(a.base), b(a.result)]);
    }
}

/// `KDGKBDIACRUC`. # C: O(MAX_DIACR)
pub fn kdgkbdiacruc(st: &KbdState, out: &mut Vec<Diacr>) {
    for i in 0..st.tables.accent_len() { out.push(st.tables.accent(i)); }
}

/// `KDSKBDIACR`/`KDSKBDIACRUC` validation: permission, then the count read
/// through `count`, then its bound. # C: O(1)
pub fn kdskbdiacr_check(perm: bool, count: impl FnOnce() -> KbdResult<u32>) -> KbdResult<usize> {
    if !perm { return Err(KbdErr::Perm); }
    let ct = count()? as usize;
    if ct >= MAX_DIACR { return Err(KbdErr::Inval); }
    Ok(ct)
}

/// Install a fetched accent table. # C: O(1)
pub fn kdskbdiacr_set(st: &mut KbdState, table: Vec<Diacr>) -> Option<Vec<Diacr>> {
    st.tables.accents.replace(table)
}

/// `KDSKBMODE` after its permission check. # C: O(NR_KEYS)
pub fn kdskbmode(st: &mut KbdState, console: usize, mode: u64) -> KbdResult<()> {
    let m = match mode { x if x == K_RAW as u64 => K_RAW, x if x == K_MEDIUMRAW as u64 => K_MEDIUMRAW,
        x if x == K_XLATE as u64 => K_XLATE, x if x == K_UNICODE as u64 => K_UNICODE,
        x if x == K_OFF as u64 => K_OFF, _ => return Err(KbdErr::Inval) };
    st.cons[console].kbdmode = m;
    if m == K_XLATE || m == K_UNICODE { st.compute_shiftstate(); }
    Ok(())
}

/// `KDSKBMETA`. # C: O(1)
pub fn kdskbmeta(st: &mut KbdState, console: usize, arg: u64) -> KbdResult<()> {
    let esc = match arg { x if x == K_METABIT as u64 => false, x if x == K_ESCPREFIX as u64 => true,
        _ => return Err(KbdErr::Inval) };
    st.cons[console].set_mode(VC_META, esc);
    Ok(())
}

/// `KDGKBMETA`. # C: O(1)
pub fn kdgkbmeta(st: &KbdState, console: usize) -> u32 {
    if st.cons[console].mode(VC_META) { K_ESCPREFIX } else { K_METABIT }
}

/// `KDGKBLED`: flags in bits 0..2, defaults in bits 4..6. # C: O(1)
pub fn kdgkbled(st: &KbdState, console: usize) -> u8 {
    let kb = &st.cons[console];
    kb.ledflagstate | kb.default_ledflagstate << LED_DEFAULT_SHIFT
}

/// `KDSKBLED`. # C: O(1)
pub fn kdskbled(st: &mut KbdState, console: usize, arg: u64, perm: bool) -> KbdResult<()> {
    if !perm { return Err(KbdErr::Perm); }
    if arg & !KBLED_MASK != 0 { return Err(KbdErr::Inval); }
    let kb = &mut st.cons[console];
    kb.ledflagstate = arg as u8 & LED_FLAG_MASK;
    kb.default_ledflagstate = (arg >> LED_DEFAULT_SHIFT) as u8 & LED_FLAG_MASK;
    Ok(())
}

/// `KDGETLED`: the lights the foreground console shows. # C: O(1)
pub fn kdgetled(st: &KbdState, fg: usize) -> u8 { st.leds(fg) as u8 }

/// `KDSETLED`: a value in 0..7 pins the lights; anything else returns them to
/// the flags. # C: O(1)
pub fn kdsetled(st: &mut KbdState, console: usize, arg: u64, perm: bool) -> KbdResult<()> {
    if !perm { return Err(KbdErr::Perm); }
    let led = arg as u32;
    if led & !LED_IOCTL_MASK == 0 {
        st.core.ledioctl = led as u8;
        st.cons[console].led_show_ioctl = true;
    } else {
        st.cons[console].led_show_ioctl = false;
    }
    Ok(())
}

