// K_RAW and K_MEDIUMRAW encodings of one key transition. `K_RAW` emits AT
// set-1 scancodes on x86 and the bare keycode elsewhere; `K_MEDIUMRAW` emits
// the keycode, with codes above 127 as `0, high 7 bits, low 7 bits`.

const UP_FLAG: u8 = 0x80;
const EXTENDED_PREFIX: u8 = 0xe0;
const EXTENDED_BIT: u16 = 0x100;
const LOW7: u16 = 0x7f;
const MEDIUMRAW_DIRECT_LIMIT: u16 = 128;

const KEY_SYSRQ: u16 = 99;
const KEY_PAUSE: u16 = 119;
const KEY_HANGEUL: u16 = 122;
const KEY_HANJA: u16 = 123;

const PAUSE_SEQ: [u8; 3] = [0xe1, 0x1d, 0x45];
const HANGEUL_CODE: u8 = 0xf2;
const HANJA_CODE: u8 = 0xf1;
const SYSRQ_ALT_CODE: u8 = 0x54;
const SYSRQ_SEQ: [u8; 4] = [0xe0, 0x2a, 0xe0, 0x37];

/// Linux keycode -> AT set-1 scancode; bit 8 = `0xe0`-prefixed, 0 = none.
/// Keycodes past the table have no scancode.
const AT_SCANCODES: [u16; 240] = [
      0,   1,   2,   3,   4,   5,   6,   7,   8,   9,  10,  11,  12,  13,  14,  15,
     16,  17,  18,  19,  20,  21,  22,  23,  24,  25,  26,  27,  28,  29,  30,  31,
     32,  33,  34,  35,  36,  37,  38,  39,  40,  41,  42,  43,  44,  45,  46,  47,
     48,  49,  50,  51,  52,  53,  54,  55,  56,  57,  58,  59,  60,  61,  62,  63,
     64,  65,  66,  67,  68,  69,  70,  71,  72,  73,  74,  75,  76,  77,  78,  79,
     80,  81,  82,  83,  84, 118,  86,  87,  88, 115, 120, 119, 121, 112, 123,  92,
    284, 285, 309,   0, 312,  91, 327, 328, 329, 331, 333, 335, 336, 337, 338, 339,
    367, 288, 302, 304, 350,  89, 334, 326, 267, 126, 268, 269, 125, 347, 348, 349,
    360, 261, 262, 263, 268, 376, 100, 101, 321, 316, 373, 286, 289, 102, 351, 355,
    103, 104, 105, 275, 287, 279, 258, 106, 274, 107, 294, 364, 358, 363, 362, 361,
    291, 108, 381, 281, 290, 272, 292, 305, 280,  99, 112, 257, 306, 359, 113, 114,
    264, 117, 271, 374, 379, 265, 266,  93,  94,  95,  85, 259, 375, 260,  90, 116,
    377, 109, 111, 277, 278, 282, 283, 295, 296, 297, 299, 300, 301, 293, 303, 307,
    308, 310, 313, 314, 315, 317, 318, 319, 320, 357, 322, 323, 324, 325, 276, 330,
    332, 340, 365, 342, 343, 344, 345, 346, 356, 270, 341, 368, 369, 370, 371, 372,
];

/// `K_RAW` on x86: AT set-1 scancodes. `alt_down` selects Alt+SysRq's single
/// code. `false` = keycode has no scancode; nothing was emitted.
/// # C: O(1)
#[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
pub(crate) fn emulate_at(keycode: u16, down: bool, alt_down: bool, out: &mut impl FnMut(u8)) -> bool {
    let up = if down { 0 } else { UP_FLAG };
    match keycode {
        KEY_PAUSE => { out(PAUSE_SEQ[0]); out(PAUSE_SEQ[1] | up); out(PAUSE_SEQ[2] | up); }
        KEY_HANGEUL => if down { out(HANGEUL_CODE) },
        KEY_HANJA => if down { out(HANJA_CODE) },
        KEY_SYSRQ if alt_down => out(SYSRQ_ALT_CODE | up),
        KEY_SYSRQ => { out(SYSRQ_SEQ[0]); out(SYSRQ_SEQ[1] | up); out(SYSRQ_SEQ[2]); out(SYSRQ_SEQ[3] | up); }
        _ => {
            let Some(&code) = AT_SCANCODES.get(keycode as usize) else { return false; };
            if code == 0 { return false; }
            if code & EXTENDED_BIT != 0 { out(EXTENDED_PREFIX); }
            out((code & LOW7) as u8 | up);
        }
    }
    true
}

/// `K_RAW` without an AT keyboard model: the keycode itself, up to 127.
/// # C: O(1)
#[cfg_attr(target_arch = "x86_64", allow(dead_code))]
pub(crate) fn emulate_plain(keycode: u16, down: bool, _alt_down: bool, out: &mut impl FnMut(u8)) -> bool {
    if keycode > LOW7 { return false; }
    out(keycode as u8 | if down { 0 } else { UP_FLAG });
    true
}

#[cfg(target_arch = "x86_64")]
pub(crate) use emulate_at as emulate;
#[cfg(not(target_arch = "x86_64"))]
pub(crate) use emulate_plain as emulate;

/// `K_MEDIUMRAW` encoding.
/// # C: O(1)
pub(crate) fn mediumraw(keycode: u16, down: bool, out: &mut impl FnMut(u8)) {
    let up = if down { 0 } else { UP_FLAG };
    if keycode < MEDIUMRAW_DIRECT_LIMIT { out(keycode as u8 | up); return; }
    out(up);
    out((keycode >> 7) as u8 | UP_FLAG);
    out((keycode & LOW7) as u8 | UP_FLAG);
}
