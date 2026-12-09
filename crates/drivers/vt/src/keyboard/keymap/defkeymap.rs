// Compiled-in default keymap: the standard US PC layout in 7 modifier
// combinations, its function-key strings and its Latin-1 compose table.
// Tables hold the stored entry form (`u(K(type, value))`).

use super::uapi::{
    cur, func, k, pad, spec, u, KG_ALT, KG_ALTGR, KG_CTRL, KG_SHIFT, KT_ASCII, KT_CONS, KT_CUR,
    KT_FN, KT_LATIN, KT_LETTER, KT_META, KT_PAD, KT_SHIFT, KT_SPEC, K_HOLE, NR_KEYS,
};

/// Keymap index of each default column: plain, shift, altgr, ctrl,
/// shift+ctrl, alt, ctrl+alt (index = OR of `1 << KG_*`).
pub const DEFAULT_MAP_IDS: [usize; 7] = [0, 1, 2, 4, 5, 8, 12];
const COLS: usize = DEFAULT_MAP_IDS.len();
const C_SHIFT: usize = 1;
const C_ALTGR: usize = 2;
const C_CTRL: usize = 3;
const C_SHIFT_CTRL: usize = 4;
const C_ALT: usize = 5;
const C_CTRL_ALT: usize = 6;

const CTRL_MASK: u8 = 0x1f;
const CASE_BIT: u8 = 0x20;
const HEX_BASE: u8 = 10;
const ESC: u8 = 0x1b;
const DEL: u8 = 0x7f;
const BS: u8 = 0x08;
const TAB: u8 = 0x09;
const CR: u8 = 0x0d;
const BEL: u8 = 0x07;
const NUL: u8 = 0x00;
const FS: u8 = 0x1c;
const GS: u8 = 0x1d;
const RS: u8 = 0x1e;
const US: u8 = 0x1f;
/// Console number offset of the altgr F-key column (Console_13..).
const ALTGR_CONS_BASE: u8 = 12;
const FN_SHIFT_OFFSET: u8 = 10;

const fn s(t: u8, v: u8) -> u16 { u(k(t, v)) }
const fn lat(c: u8) -> u16 { s(KT_LATIN, c) }
const fn meta(c: u8) -> u16 { s(KT_META, c) }
const fn fnk(v: u8) -> u16 { s(KT_FN, v) }
const fn sp(v: u8) -> u16 { s(KT_SPEC, v) }
const fn kp(v: u8) -> u16 { s(KT_PAD, v) }
const fn cons(n: u8) -> u16 { s(KT_CONS, n) }
const fn cu(v: u8) -> u16 { s(KT_CUR, v) }
const fn sh(g: u8) -> u16 { s(KT_SHIFT, g) }
const fn asc(d: u8) -> u16 { s(KT_ASCII, d) }
const fn hex(d: u8) -> u16 { s(KT_ASCII, HEX_BASE + d) }
const HOLE: u16 = u(K_HOLE);

/// One keycode's base definition before per-modifier overrides.
#[derive(Copy, Clone)]
enum Row {
    Hole,
    /// The same keysym in every default map.
    All(u16),
    /// A CapsLock-sensitive letter: case pair, control code and Meta forms.
    Letter(u8),
    /// Leading columns (plain, shift, altgr); the rest are holes.
    Cols(&'static [u16]),
    /// F1..F10 (`n` = 0..9): F<n>, F<n+10>, Console_<n+13>.
    Fkey(u8),
}

const LAYOUT: [(u8, Row); 120] = {
    use Row::*;
    [
        (0, Hole), (1, Cols(&[lat(ESC), lat(ESC)])),
        (2, Cols(&[lat(b'1'), lat(b'!')])), (3, Cols(&[lat(b'2'), lat(b'@'), lat(b'@')])),
        (4, Cols(&[lat(b'3'), lat(b'#')])), (5, Cols(&[lat(b'4'), lat(b'$'), lat(b'$')])),
        (6, Cols(&[lat(b'5'), lat(b'%')])), (7, Cols(&[lat(b'6'), lat(b'^')])),
        (8, Cols(&[lat(b'7'), lat(b'&'), lat(b'{')])), (9, Cols(&[lat(b'8'), lat(b'*'), lat(b'[')])),
        (10, Cols(&[lat(b'9'), lat(b'('), lat(b']')])), (11, Cols(&[lat(b'0'), lat(b')'), lat(b'}')])),
        (12, Cols(&[lat(b'-'), lat(b'_'), lat(b'\\')])), (13, Cols(&[lat(b'='), lat(b'+')])),
        (14, Cols(&[lat(DEL), lat(DEL)])), (15, Cols(&[lat(TAB), lat(TAB)])),
        (16, Letter(b'q')), (17, Letter(b'w')), (18, Letter(b'e')), (19, Letter(b'r')),
        (20, Letter(b't')), (21, Letter(b'y')), (22, Letter(b'u')), (23, Letter(b'i')),
        (24, Letter(b'o')), (25, Letter(b'p')),
        (26, Cols(&[lat(b'['), lat(b'{')])), (27, Cols(&[lat(b']'), lat(b'}'), lat(b'~')])),
        (28, All(sp(spec::ENTER))), (29, All(sh(KG_CTRL))),
        (30, Letter(b'a')), (31, Letter(b's')), (32, Letter(b'd')), (33, Letter(b'f')),
        (34, Letter(b'g')), (35, Letter(b'h')), (36, Letter(b'j')), (37, Letter(b'k')),
        (38, Letter(b'l')),
        (39, Cols(&[lat(b';'), lat(b':')])), (40, Cols(&[lat(b'\''), lat(b'"')])),
        (41, Cols(&[lat(b'`'), lat(b'~')])), (42, All(sh(KG_SHIFT))),
        (43, Cols(&[lat(b'\\'), lat(b'|')])),
        (44, Letter(b'z')), (45, Letter(b'x')), (46, Letter(b'c')), (47, Letter(b'v')),
        (48, Letter(b'b')), (49, Letter(b'n')), (50, Letter(b'm')),
        (51, Cols(&[lat(b','), lat(b'<')])), (52, Cols(&[lat(b'.'), lat(b'>')])),
        (53, Cols(&[lat(b'/'), lat(b'?')])), (54, All(sh(KG_SHIFT))),
        (55, All(kp(pad::STAR))), (56, All(sh(KG_ALT))),
        (57, Cols(&[lat(b' '), lat(b' ')])), (58, All(sp(spec::CAPS))),
        (59, Fkey(0)), (60, Fkey(1)), (61, Fkey(2)), (62, Fkey(3)), (63, Fkey(4)),
        (64, Fkey(5)), (65, Fkey(6)), (66, Fkey(7)), (67, Fkey(8)), (68, Fkey(9)),
        (69, All(sp(spec::NUM))),
        (70, Cols(&[sp(spec::HOLD), sp(spec::SH_MEM), sp(spec::SH_REGS)])),
        (71, All(kp(pad::P7))), (72, All(kp(pad::P8))), (73, All(kp(pad::P9))),
        (74, All(kp(pad::MINUS))),
        (75, All(kp(pad::P4))), (76, All(kp(pad::P5))), (77, All(kp(pad::P6))),
        (78, All(kp(pad::PLUS))),
        (79, All(kp(pad::P1))), (80, All(kp(pad::P2))), (81, All(kp(pad::P3))),
        (82, All(kp(pad::P0))), (83, All(kp(pad::DOT))), (84, All(sp(spec::CONS))),
        (85, Hole), (86, Cols(&[lat(b'<'), lat(b'>'), lat(b'|')])),
        (87, Cols(&[fnk(func::F11), fnk(func::F11), cons(22)])),
        (88, Cols(&[fnk(func::F11 + 1), fnk(func::F11 + 1), cons(23)])),
        (89, Hole), (90, Hole), (91, Hole), (92, Hole), (93, Hole), (94, Hole), (95, Hole),
        (96, All(kp(pad::ENTER))), (97, All(sh(KG_CTRL))), (98, All(kp(pad::SLASH))),
        (99, Cols(&[lat(FS)])), (100, All(sh(KG_ALTGR))), (101, All(sp(spec::BREAK))),
        (102, All(fnk(func::FIND))), (103, All(cu(cur::UP))), (104, All(fnk(func::PGUP))),
        (105, All(cu(cur::LEFT))), (106, All(cu(cur::RIGHT))), (107, All(fnk(func::SELECT))),
        (108, All(cu(cur::DOWN))), (109, All(fnk(func::PGDN))), (110, All(fnk(func::INSERT))),
        (111, All(fnk(func::REMOVE))), (112, All(fnk(func::MACRO))), (113, All(fnk(func::F13))),
        (114, All(fnk(func::F13 + 1))), (115, All(fnk(func::HELP))), (116, All(fnk(func::DO))),
        (117, All(fnk(func::F17))), (118, All(kp(pad::PLUSMINUS))), (119, All(fnk(func::PAUSE))),
    ]
};

/// Per-modifier overrides applied after the base rows: (column, keycode, keysym).
const OVERRIDES: &[(usize, u8, u16)] = &[
    (C_ALT, 1, meta(ESC)), (C_ALT, 2, meta(b'1')),
    (C_CTRL, 3, lat(NUL)), (C_SHIFT_CTRL, 3, lat(NUL)), (C_ALT, 3, meta(b'2')),
    (C_CTRL, 4, lat(ESC)), (C_ALT, 4, meta(b'3')),
    (C_CTRL, 5, lat(FS)), (C_ALT, 5, meta(b'4')),
    (C_CTRL, 6, lat(GS)), (C_ALT, 6, meta(b'5')),
    (C_CTRL, 7, lat(RS)), (C_ALT, 7, meta(b'6')),
    (C_CTRL, 8, lat(US)), (C_ALT, 8, meta(b'7')),
    (C_CTRL, 9, lat(DEL)), (C_ALT, 9, meta(b'8')),
    (C_ALT, 10, meta(b'9')), (C_ALT, 11, meta(b'0')),
    (C_CTRL, 12, lat(US)), (C_SHIFT_CTRL, 12, lat(US)), (C_ALT, 12, meta(b'-')),
    (C_ALT, 13, meta(b'=')),
    (C_CTRL, 14, lat(BS)), (C_ALT, 14, meta(DEL)),
    (C_ALT, 15, meta(TAB)),
    (C_ALTGR, 18, hex(0xe)),
    (C_CTRL, 26, lat(ESC)), (C_ALT, 26, meta(b'[')),
    (C_CTRL, 27, lat(GS)), (C_ALT, 27, meta(b']')),
    (C_ALT, 28, meta(CR)),
    (C_ALTGR, 30, hex(0xa)), (C_ALTGR, 32, hex(0xd)), (C_ALTGR, 33, hex(0xf)),
    (C_ALT, 39, meta(b';')),
    (C_CTRL, 40, lat(BEL)), (C_ALT, 40, meta(b'\'')),
    (C_CTRL, 41, lat(NUL)), (C_ALT, 41, meta(b'`')),
    (C_CTRL, 43, lat(FS)), (C_ALT, 43, meta(b'\\')),
    (C_ALTGR, 46, hex(0xc)), (C_ALTGR, 48, hex(0xb)),
    (C_ALT, 51, meta(b',')),
    (C_CTRL, 52, sp(spec::COMPOSE)), (C_ALT, 52, meta(b'.')),
    (C_CTRL, 53, lat(DEL)), (C_ALT, 53, meta(b'/')),
    (C_CTRL, 57, lat(NUL)), (C_ALT, 57, meta(b' ')),
    (C_SHIFT, 69, sp(spec::BARENUMLOCK)),
    (C_CTRL, 70, sp(spec::SH_STAT)), (C_ALT, 70, sp(spec::HOLD)),
    (C_ALT, 71, asc(7)), (C_ALTGR, 71, hex(7)),
    (C_ALT, 72, asc(8)), (C_ALTGR, 72, hex(8)),
    (C_ALT, 73, asc(9)), (C_ALTGR, 73, hex(9)),
    (C_ALT, 75, asc(4)), (C_ALTGR, 75, hex(4)),
    (C_ALT, 76, asc(5)), (C_ALTGR, 76, hex(5)),
    (C_ALT, 77, asc(6)), (C_ALTGR, 77, hex(6)),
    (C_ALT, 79, asc(1)), (C_ALTGR, 79, hex(1)),
    (C_ALT, 80, asc(2)), (C_ALTGR, 80, hex(2)),
    (C_ALT, 81, asc(3)), (C_ALTGR, 81, hex(3)),
    (C_ALT, 82, asc(0)), (C_ALTGR, 82, hex(0)),
    (C_CTRL_ALT, 83, sp(spec::BOOT)),
    (C_ALT, 86, meta(b'<')),
    (C_CTRL, 99, lat(FS)), (C_ALT, 99, lat(FS)),
    (C_SHIFT, 104, sp(spec::SCROLLBACK)),
    (C_ALT, 105, sp(spec::DECRCONSOLE)), (C_ALT, 106, sp(spec::INCRCONSOLE)),
    (C_SHIFT, 109, sp(spec::SCROLLFORW)),
    (C_CTRL_ALT, 111, sp(spec::BOOT)),
];

/// F-key rows also map Ctrl to the F-key and Alt / Ctrl+Alt to Console_<n>.
const FKEY_CODES: [(u8, u8); 12] =
    [(59, 0), (60, 1), (61, 2), (62, 3), (63, 4), (64, 5), (65, 6), (66, 7), (67, 8), (68, 9),
     (87, func::F11), (88, func::F11 + 1)];

const fn build() -> [[u16; NR_KEYS]; COLS] {
    let mut m = [[HOLE; NR_KEYS]; COLS];
    let mut i = 0;
    while i < LAYOUT.len() {
        let (kc, row) = LAYOUT[i];
        let kc = kc as usize;
        match row {
            Row::Hole => {}
            Row::All(v) => { let mut c = 0; while c < COLS { m[c][kc] = v; c += 1; } }
            Row::Letter(l) => {
                let up = l & !CASE_BIT;
                let ctl = l & CTRL_MASK;
                m[0][kc] = s(KT_LETTER, l);
                m[C_SHIFT][kc] = s(KT_LETTER, up);
                m[C_ALTGR][kc] = s(KT_LETTER, l);
                m[C_CTRL][kc] = lat(ctl);
                m[C_SHIFT_CTRL][kc] = lat(ctl);
                m[C_ALT][kc] = meta(l);
                m[C_CTRL_ALT][kc] = meta(ctl);
            }
            Row::Cols(v) => { let mut c = 0; while c < v.len() { m[c][kc] = v[c]; c += 1; } }
            Row::Fkey(n) => {
                m[0][kc] = fnk(n);
                m[C_SHIFT][kc] = fnk(n + FN_SHIFT_OFFSET);
                m[C_ALTGR][kc] = cons(n + ALTGR_CONS_BASE);
            }
        }
        i += 1;
    }
    let mut f = 0;
    while f < FKEY_CODES.len() {
        let (kc, n) = FKEY_CODES[f];
        m[C_CTRL][kc as usize] = fnk(n);
        m[C_ALT][kc as usize] = cons(f as u8);
        m[C_CTRL_ALT][kc as usize] = cons(f as u8);
        f += 1;
    }
    let mut o = 0;
    while o < OVERRIDES.len() {
        let (c, kc, v) = OVERRIDES[o];
        m[c][kc as usize] = v;
        o += 1;
    }
    m
}

/// The 7 default maps in `DEFAULT_MAP_IDS` order.
pub static DEFAULT_MAPS: [[u16; NR_KEYS]; COLS] = build();

/// Default function-key strings: (`KT_FN` value, bytes).
pub const DEFAULT_FUNCS: [(u8, &[u8]); 28] = [
    (0, b"\x1b[[A"), (1, b"\x1b[[B"), (2, b"\x1b[[C"), (3, b"\x1b[[D"), (4, b"\x1b[[E"),
    (5, b"\x1b[17~"), (6, b"\x1b[18~"), (7, b"\x1b[19~"), (8, b"\x1b[20~"), (9, b"\x1b[21~"),
    (10, b"\x1b[23~"), (11, b"\x1b[24~"), (12, b"\x1b[25~"), (13, b"\x1b[26~"),
    (14, b"\x1b[28~"), (15, b"\x1b[29~"), (16, b"\x1b[31~"), (17, b"\x1b[32~"),
    (18, b"\x1b[33~"), (19, b"\x1b[34~"),
    (func::FIND, b"\x1b[1~"), (func::INSERT, b"\x1b[2~"), (func::REMOVE, b"\x1b[3~"),
    (func::SELECT, b"\x1b[4~"), (func::PGUP, b"\x1b[5~"), (func::PGDN, b"\x1b[6~"),
    (func::MACRO, b"\x1b[M"), (func::PAUSE, b"\x1b[P"),
];

/// Default compose / dead-key table: (diacritic, base, result), Latin-1.
pub const DEFAULT_ACCENTS: [(char, char, char); 68] = [
    ('`', 'A', 'À'), ('`', 'a', 'à'), ('\'', 'A', 'Á'), ('\'', 'a', 'á'),
    ('^', 'A', 'Â'), ('^', 'a', 'â'), ('~', 'A', 'Ã'), ('~', 'a', 'ã'),
    ('"', 'A', 'Ä'), ('"', 'a', 'ä'), ('O', 'A', 'Å'), ('o', 'a', 'å'),
    ('0', 'A', 'Å'), ('0', 'a', 'å'), ('A', 'A', 'Å'), ('a', 'a', 'å'),
    ('A', 'E', 'Æ'), ('a', 'e', 'æ'), (',', 'C', 'Ç'), (',', 'c', 'ç'),
    ('`', 'E', 'È'), ('`', 'e', 'è'), ('\'', 'E', 'É'), ('\'', 'e', 'é'),
    ('^', 'E', 'Ê'), ('^', 'e', 'ê'), ('"', 'E', 'Ë'), ('"', 'e', 'ë'),
    ('`', 'I', 'Ì'), ('`', 'i', 'ì'), ('\'', 'I', 'Í'), ('\'', 'i', 'í'),
    ('^', 'I', 'Î'), ('^', 'i', 'î'), ('"', 'I', 'Ï'), ('"', 'i', 'ï'),
    ('-', 'D', 'Ð'), ('-', 'd', 'ð'), ('~', 'N', 'Ñ'), ('~', 'n', 'ñ'),
    ('`', 'O', 'Ò'), ('`', 'o', 'ò'), ('\'', 'O', 'Ó'), ('\'', 'o', 'ó'),
    ('^', 'O', 'Ô'), ('^', 'o', 'ô'), ('~', 'O', 'Õ'), ('~', 'o', 'õ'),
    ('"', 'O', 'Ö'), ('"', 'o', 'ö'), ('/', 'O', 'Ø'), ('/', 'o', 'ø'),
    ('`', 'U', 'Ù'), ('`', 'u', 'ù'), ('\'', 'U', 'Ú'), ('\'', 'u', 'ú'),
    ('^', 'U', 'Û'), ('^', 'u', 'û'), ('"', 'U', 'Ü'), ('"', 'u', 'ü'),
    ('\'', 'Y', 'Ý'), ('\'', 'y', 'ý'), ('T', 'H', 'Þ'), ('t', 'h', 'þ'),
    ('s', 's', 'ß'), ('"', 'y', 'ÿ'), ('s', 'z', 'ß'), ('i', 'j', 'ÿ'),
];
