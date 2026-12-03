//! Layouts built from the German and French keymap records the display
//! publishes (fixtures the compositor's tests check against live XKB data),
//! driven through the same decisions the key path and ToUnicodeEx take.
use super::*;
use super::registry::{resolve, Layouts};
use super::translate::{to_unicode, translate, Translation, WM_CHAR, WM_DEADCHAR, WM_KEYDOWN};
use syscall::nt_compositor::keymap::{DeadTrans, Key, Keymap, Layout};

const LOCALE: u32 = 0x0409;
const DE_HKL: u64 = 0x0407_0409;
const FR_HKL: u64 = 0x040c_0409;
const VK_SHIFT: usize = 0x10;
const VK_CONTROL: usize = 0x11;
const VK_MENU: usize = 0x12;
const VK_CAPITAL: usize = 0x14;
const VK_OEM_6: u32 = 0xdd;
const VK_OEM_7: u32 = 0xde;

fn de() -> Layout { include!("../../../../syscall/src/nt_compositor/tests/fixtures/xkb_de.rs.in") }
fn fr() -> Layout { include!("../../../../syscall/src/nt_compositor/tests/fixtures/xkb_fr.rs.in") }
fn layouts(list: alloc::vec::Vec<Layout>, active: u32) -> Layouts { Layouts::from_keymap(&Keymap { active, layouts: list }, LOCALE) }
fn keys(held: &[usize]) -> [u8; 256] { let mut state = [0u8; 256]; for vkey in held { state[*vkey] = 0x80; } state }
fn typed(layout: &KbdLayout, vkey: u32, state: &[u8; 256]) -> Option<u16> { layout.vkey_to_wchar(vkey, state).map(|typed| typed.unit) }

/// A German keyboard is QWERTZ with its umlauts on the OEM keys, a French one
/// AZERTY; the keys outside the letter block keep their US virtual keys.
#[test]
fn a_layouts_language_picks_its_scan_code_family() {
    let de = xkb::build(&de(), DE_HKL);
    let fr = xkb::build(&fr(), FR_HKL);
    let vkey = |layout: &KbdLayout, scan| layout.scan_to_key(scan, false).unwrap().vkey;
    assert_eq!((vkey(&de, 0x15), vkey(&de, 0x2c), vkey(&de, 0x28), vkey(&de, 0x27)), (b'Z', b'Y', VK_OEM_7 as u8, 0xc0));
    assert_eq!((vkey(&fr, 0x10), vkey(&fr, 0x11), vkey(&fr, 0x1e), vkey(&fr, 0x27), vkey(&fr, 0x2c)), (b'A', b'Z', b'Q', b'M', b'W'));
    assert_eq!(vkey(&de, 0x1c), 0x0d);
    assert_eq!(vkey(&de, 0x148), 0x26);
    assert_eq!(xkb::langid(b"de:nodeadkeys"), 0x0407);
    assert_eq!(xkb::langid(b"xx"), 0x1000);
}

/// The scan code a key message reports, and Num Lock turning the keypad into
/// digits, are the layout owner's decisions.
#[test]
fn the_key_path_reports_remapped_scan_codes_and_keypad_digits() {
    let us = KbdLayout::us(0x0409_0409);
    assert_eq!(us.scan_to_key(0x47, false), Some(KeyStroke { vkey: 0x24, scan: 0x47 }));
    assert_eq!(us.scan_to_key(0x47, true), Some(KeyStroke { vkey: 0x67, scan: 0x47 }));
    assert_eq!(us.scan_to_key(0x147, true), Some(KeyStroke { vkey: 0x24, scan: 0x147 }));
    assert_eq!(us.scan_to_key(0x45, false), Some(KeyStroke { vkey: 0x90, scan: 0x145 }));
    assert_eq!(us.scan_to_key(0x36, false), Some(KeyStroke { vkey: 0xa1, scan: 0x136 }));
    assert_eq!(us.scan_to_key(0x21d, false), Some(KeyStroke { vkey: 0x13, scan: 0x45 }));
    assert_eq!(us.scan_to_key(0x138, false), Some(KeyStroke { vkey: 0xa5, scan: 0x138 }));
    assert_eq!(us.scan_to_key(0x00, false), None);
    assert_eq!(us.scan_to_key(0x300, false), None);
}

/// German letters, Shift and Caps Lock; AltGr is Control+Alt and only on a
/// layout that has a level three.
#[test]
fn german_umlauts_and_altgr_levels() {
    let de = xkb::build(&de(), DE_HKL);
    assert!(de.altgr());
    assert_eq!(typed(&de, VK_OEM_7, &keys(&[])), Some(0xe4));
    assert_eq!(typed(&de, VK_OEM_7, &keys(&[VK_SHIFT])), Some(0xc4));
    let mut caps = keys(&[]); caps[VK_CAPITAL] = 1;
    assert_eq!(typed(&de, VK_OEM_7, &caps), Some(0xc4));
    assert_eq!(typed(&de, b'Z' as u32, &keys(&[])), Some(b'z' as u16));
    assert_eq!(typed(&de, b'Q' as u32, &keys(&[VK_CONTROL, VK_MENU])), Some(b'@' as u16));
    assert_eq!(typed(&de, b'E' as u32, &keys(&[VK_CONTROL, VK_MENU])), Some(0x20ac));
    // Alt alone types the plain character, for a menu's mnemonic.
    assert_eq!(typed(&de, b'Q' as u32, &keys(&[VK_MENU])), Some(b'q' as u16));
    // Control alone reads the US table: Control+letter is its control code.
    assert_eq!(typed(&de, b'Q' as u32, &keys(&[VK_CONTROL])), Some(0x11));
    assert_eq!(de.wchar_to_vkey(b'@' as u16), Some(0x0600 | b'Q' as u16));
    assert_eq!(de.wchar_to_vkey(0xe4), Some(VK_OEM_7 as u16));
    assert_eq!(de.map_virtual_key(0x15, MAPVK_VSC_TO_VK), b'Z' as u32);
    assert_eq!(de.map_virtual_key(b'Y' as u32, MAPVK_VK_TO_VSC), 0x2c);
    // The keypad decimal key types the layout's separator; Delete types nothing.
    assert_eq!(typed(&de, 0x6e, &keys(&[])), Some(b',' as u16));
    assert_eq!(typed(&de, 0x2e, &keys(&[])), None);
    assert_eq!(typed(&de, 0x0d, &keys(&[])), Some(0x0d));
    let us = KbdLayout::us(0x0409_0409);
    assert!(!us.altgr());
    assert_eq!(typed(&us, b'Q' as u32, &keys(&[VK_CONTROL, VK_MENU])), None);
}

/// A French dead circumflex types nothing on its own, composes with the next
/// key that has a composition, and otherwise both characters are typed.
#[test]
fn french_dead_keys_compose_or_type_both_characters() {
    let fr = xkb::build(&fr(), FR_HKL);
    let none = keys(&[]);
    let mut held = 0u16;
    let dead = to_unicode(&fr, VK_OEM_6, 0x1a, &none, &mut held);
    assert_eq!((dead.count(), dead.typed()), (-1, &[b'^' as u16][..]));
    assert_eq!(held, b'^' as u16);
    let composed = to_unicode(&fr, b'E' as u32, 0x12, &none, &mut held);
    assert_eq!((composed.count(), composed.typed(), held), (1, &[0xea][..], 0));
    let _ = to_unicode(&fr, VK_OEM_6, 0x1a, &none, &mut held);
    // A key that types nothing leaves the accent held.
    assert_eq!(to_unicode(&fr, 0x70, 0x3b, &none, &mut held).count(), 0);
    let both = to_unicode(&fr, b'Q' as u32, 0x1e, &none, &mut held);
    assert_eq!((both.count(), both.typed(), held), (2, &[b'^' as u16, b'q' as u16][..], 0));
    let _ = to_unicode(&fr, VK_OEM_6, 0x1a, &none, &mut held);
    assert_eq!(to_unicode(&fr, b' ' as u32, 0x39, &none, &mut held).typed(), &[b'^' as u16]);
}

/// TranslateMessage posts the dead character, then the composition.
#[test]
fn translate_posts_a_dead_character_then_the_composition() {
    let fr = xkb::build(&fr(), FR_HKL);
    let mut held = 0u16;
    let first = translate(WM_KEYDOWN, VK_OEM_6 as u64, 0x001a_0001, |vkey, scan| to_unicode(&fr, vkey, scan, &[0; 256], &mut held));
    assert_eq!(first, Translation { result: true, posts: [Some((WM_DEADCHAR, b'^' as u64, 0x001a_0001)), None] });
    let second = translate(WM_KEYDOWN, b'E' as u64, 0x0012_0001, |vkey, scan| to_unicode(&fr, vkey, scan, &[0; 256], &mut held));
    assert_eq!(second, Translation { result: true, posts: [Some((WM_CHAR, 0xea, 0x0012_0001)), None] });
    let _ = translate(WM_KEYDOWN, VK_OEM_6 as u64, 0x001a_0001, |vkey, scan| to_unicode(&fr, vkey, scan, &[0; 256], &mut held));
    let both = translate(WM_KEYDOWN, b'Q' as u64, 0x001e_0001, |vkey, scan| to_unicode(&fr, vkey, scan, &[0; 256], &mut held));
    assert_eq!(both.posts, [Some((WM_CHAR, b'^' as u64, 0x001e_0001)), Some((WM_CHAR, b'q' as u64, 0x001e_0001))]);
}

/// Every group of the keymap is a layout under its own handle: the first of
/// a language under the language, a second under a layout id; a handle no
/// group carries selects the US layout.
#[test]
fn the_keymaps_groups_are_the_desktops_layouts() {
    let mut nodead = de(); nodead.name = b"de:nodeadkeys".to_vec();
    let registry = layouts(alloc::vec![de(), fr(), nodead], 1);
    assert_eq!(registry.handles(), alloc::vec![DE_HKL, FR_HKL, 0xf001_0409]);
    assert_eq!(registry.active(), FR_HKL);
    assert_eq!(resolve(Some(&registry), FR_HKL).scan_to_key(0x10, false).unwrap().vkey, b'A');
    let fallback = resolve(Some(&registry), 0x0411_0409);
    assert_eq!((fallback.hkl, fallback.scan_to_key(0x10, false).unwrap().vkey), (0x0411_0409, b'Q'));
    assert_eq!(resolve(None, 0x0409_0409).scan_to_key(0x15, false).unwrap().vkey, b'Y');
}

/// A keymap entry the record cannot type as one UTF-16 unit is no character.
#[test]
fn a_character_outside_the_16_bit_plane_is_none() {
    let layout = Layout { name: b"us".to_vec(), keys: alloc::vec![Key { scan: 0x1e, plain: [0x1f600, b'A' as u32, 0, 0], caps: [0x1f600, b'A' as u32, 0, 0] }],
        dead: alloc::vec![DeadTrans { accent: 0x1f600, base: b'a' as u32, composed: 0xe1 }] };
    let built = xkb::build(&layout, 0x0409_0409);
    assert_eq!(typed(&built, b'A' as u32, &keys(&[])), None);
    assert_eq!(typed(&built, b'A' as u32, &keys(&[VK_SHIFT])), Some(b'A' as u16));
    assert_eq!(built.compose(0xf600, b'a' as u16), None);
}
