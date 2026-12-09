// Keyboard UAPI: keysym encoding, table sizes, modifier groups, keysym
// values the VT layer itself acts on, and the kbd_struct flag bit numbers.

pub const NR_KEYS: usize = 256;
pub const MAX_NR_KEYMAPS: usize = 256;
/// Allocated keymaps beyond this need `CAP_SYS_RESOURCE`.
pub const MAX_NR_OF_USER_KEYMAPS: usize = 256;
pub const MAX_NR_FUNC: usize = 256;
pub const MAX_DIACR: usize = 256;
/// `kbsentry.kb_string` capacity, NUL included.
pub const KB_STRING_LEN: usize = 512;

pub const KT_LATIN: u8 = 0;
pub const KT_FN: u8 = 1;
pub const KT_SPEC: u8 = 2;
pub const KT_PAD: u8 = 3;
pub const KT_DEAD: u8 = 4;
pub const KT_CONS: u8 = 5;
pub const KT_CUR: u8 = 6;
pub const KT_SHIFT: u8 = 7;
pub const KT_META: u8 = 8;
pub const KT_ASCII: u8 = 9;
pub const KT_LOCK: u8 = 10;
pub const KT_LETTER: u8 = 11;
pub const KT_SLOCK: u8 = 12;
pub const KT_DEAD2: u8 = 13;
pub const KT_BRL: u8 = 14;
pub const KT_CSI: u8 = 15;
pub const NR_TYPES: u8 = 16;

/// Stored-table form marker: a stored entry whose high byte is `>= 0xf0` is a
/// typed keysym; below it, the entry is a Unicode codepoint.
pub const KT_STORED_BASE: u8 = 0xf0;
const STORE_XOR: u16 = 0xf000;

/// `K(t, v)`. # C: O(1)
pub const fn k(t: u8, v: u8) -> u16 { ((t as u16) << 8) | v as u16 }
/// `KTYP`. # C: O(1)
pub const fn ktyp(x: u16) -> u8 { (x >> 8) as u8 }
/// `KVAL`. # C: O(1)
pub const fn kval(x: u16) -> u8 { (x & 0xff) as u8 }
/// User keysym <-> stored table entry (an involution). # C: O(1)
pub const fn u(x: u16) -> u16 { x ^ STORE_XOR }

pub const KG_SHIFT: u8 = 0;
pub const KG_ALTGR: u8 = 1;
pub const KG_CTRL: u8 = 2;
pub const KG_ALT: u8 = 3;
pub const KG_SHIFTL: u8 = 4;
pub const KG_SHIFTR: u8 = 5;
pub const KG_CTRLL: u8 = 6;
pub const KG_CTRLR: u8 = 7;
pub const KG_CAPSSHIFT: u8 = 8;
pub const NR_SHIFT: usize = 9;

pub const NR_PAD: u8 = 20;
pub const NR_DEAD: u8 = 27;
pub const NR_ASCII: u8 = 26;
pub const NR_LOCK: u8 = 9;
pub const NR_BRL: u8 = 11;
/// `KT_SPEC` function-handler count (`K_HOLE` .. `K_BARENUMLOCK`).
pub const NR_FN_HANDLERS: u8 = 20;
pub const MAX_CSI_VAL: u8 = 99;
pub const MAX_CUR_VAL: u8 = 3;

pub const K_HOLE: u16 = k(KT_SPEC, 0);
pub const K_SAK: u16 = k(KT_SPEC, 15);
pub const K_ALLOCATED: u16 = k(KT_SPEC, 126);
pub const K_NOSUCHMAP: u16 = k(KT_SPEC, 127);
pub const K_CAPSSHIFT: u16 = k(KT_SHIFT, KG_CAPSSHIFT);

/// `KT_SPEC` values (function handlers).
pub mod spec {
    pub const NULL: u8 = 0;
    pub const ENTER: u8 = 1;
    pub const SH_REGS: u8 = 2;
    pub const SH_MEM: u8 = 3;
    pub const SH_STAT: u8 = 4;
    pub const BREAK: u8 = 5;
    pub const CONS: u8 = 6;
    pub const CAPS: u8 = 7;
    pub const NUM: u8 = 8;
    pub const HOLD: u8 = 9;
    pub const SCROLLFORW: u8 = 10;
    pub const SCROLLBACK: u8 = 11;
    pub const BOOT: u8 = 12;
    pub const CAPSON: u8 = 13;
    pub const COMPOSE: u8 = 14;
    pub const SAK: u8 = 15;
    pub const DECRCONSOLE: u8 = 16;
    pub const INCRCONSOLE: u8 = 17;
    pub const SPAWNCONSOLE: u8 = 18;
    pub const BARENUMLOCK: u8 = 19;
}

/// `KT_FN` values the keypad redirects to.
pub mod func {
    pub const F1: u8 = 0;
    pub const F11: u8 = 10;
    pub const F13: u8 = 12;
    pub const F17: u8 = 16;
    pub const FIND: u8 = 20;
    pub const INSERT: u8 = 21;
    pub const REMOVE: u8 = 22;
    pub const SELECT: u8 = 23;
    pub const PGUP: u8 = 24;
    pub const PGDN: u8 = 25;
    pub const MACRO: u8 = 26;
    pub const HELP: u8 = 27;
    pub const DO: u8 = 28;
    pub const PAUSE: u8 = 29;
}

/// `KT_PAD` values.
pub mod pad {
    pub const P0: u8 = 0;
    pub const P1: u8 = 1;
    pub const P2: u8 = 2;
    pub const P3: u8 = 3;
    pub const P4: u8 = 4;
    pub const P5: u8 = 5;
    pub const P6: u8 = 6;
    pub const P7: u8 = 7;
    pub const P8: u8 = 8;
    pub const P9: u8 = 9;
    pub const PLUS: u8 = 10;
    pub const MINUS: u8 = 11;
    pub const STAR: u8 = 12;
    pub const SLASH: u8 = 13;
    pub const ENTER: u8 = 14;
    pub const COMMA: u8 = 15;
    pub const DOT: u8 = 16;
    pub const PLUSMINUS: u8 = 17;
}

/// `KT_CUR` values.
pub mod cur {
    pub const DOWN: u8 = 0;
    pub const LEFT: u8 = 1;
    pub const RIGHT: u8 = 2;
    pub const UP: u8 = 3;
}

/// `kbd_struct.ledflagstate` bits.
pub const VC_SCROLLOCK: u8 = 0;
pub const VC_NUMLOCK: u8 = 1;
pub const VC_CAPSLOCK: u8 = 2;
/// `kbd_struct.modeflags` bits.
pub const VC_APPLIC: u8 = 0;
pub const VC_CKMODE: u8 = 1;
pub const VC_REPEAT: u8 = 2;
pub const VC_CRLF: u8 = 3;
pub const VC_META: u8 = 4;
/// `KDSKBLED` accepts flags in bits 0..2 and defaults in bits 4..6.
pub const KBLED_MASK: u64 = 0x77;
pub const LED_FLAG_MASK: u8 = 0x7;
pub const LED_DEFAULT_SHIFT: u8 = 4;
/// `KDGETLED` reports the low byte of the shown LED state.
pub const LED_IOCTL_MASK: u32 = 0x7;

/// `KDSKBMETA` arguments.
pub const K_METABIT: u32 = 0x03;
pub const K_ESCPREFIX: u32 = 0x04;

/// Braille patterns block base.
pub const BRL_UC_ROW: u32 = 0x2800;
