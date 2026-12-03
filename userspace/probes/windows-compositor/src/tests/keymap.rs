use super::*;
use std::ffi::{c_char, CString};
use crate::ffi::{XkbContext, xkb_context_new, xkb_context_unref, xkb_keymap_unref};

#[repr(C)]
struct Names { rules: *const c_char, model: *const c_char, layout: *const c_char, variant: *const c_char, options: *const c_char }
#[link(name = "xkbcommon")]
extern "C" {
    fn xkb_keymap_new_from_names(context: *mut XkbContext, names: *const Names, flags: u32) -> *mut XkbKeymap;
}

/// The record of a keymap compiled from RMLVO names, with the en_US UTF-8
/// compose table.
fn record(layout: &str, variant: &str) -> Keymap {
    // SAFETY: xkb_context_new takes flags only and returns an owned context.
    let context = unsafe { xkb_context_new(0) };
    assert!(!context.is_null());
    let (layout_c, variant_c) = (CString::new(layout).unwrap(), CString::new(variant).unwrap());
    let names = Names { rules: c"evdev".as_ptr(), model: c"pc105".as_ptr(), layout: layout_c.as_ptr(), variant: variant_c.as_ptr(), options: c"".as_ptr() };
    // SAFETY: xkb_keymap_new_from_names reads live NUL-terminated names.
    let keymap = unsafe { xkb_keymap_new_from_names(context, &names, 0) };
    assert!(!keymap.is_null());
    // SAFETY: the compose table is built from the live context and a NUL-terminated locale.
    let table = unsafe { ffi::xkb_compose_table_new_from_locale(context, c"en_US.UTF-8".as_ptr(), 0) };
    let names: Vec<Vec<u8>> = layout.split(',').zip(variant.split(',').chain(std::iter::repeat(""))).map(|(l, v)| if v.is_empty() { l.as_bytes().to_vec() } else { format!("{l}:{v}").into_bytes() }).collect();
    let out = describe(keymap, &names, 0, table).unwrap();
    // SAFETY: owned compose table, keymap and context are released once in ref order.
    unsafe { if !table.is_null() { ffi::xkb_compose_table_unref(table); } xkb_keymap_unref(keymap); xkb_context_unref(context); }
    out
}

/// Rust expression of one layout, the fixture form the kernel tests read.
fn fixture(layout: &Layout) -> String {
    let mut out = format!("Layout {{ name: b\"{}\".to_vec(), keys: alloc::vec![\n", String::from_utf8_lossy(&layout.name));
    for key in &layout.keys { out += &format!("    Key {{ scan: {:#05x}, plain: {:#x?}, caps: {:#x?} }},\n", key.scan, key.plain, key.caps).replace('\n', " ").replace("  ", " ").trim_end().to_string(); out.push('\n'); }
    out += "], dead: alloc::vec![\n";
    for entry in &layout.dead { out += &format!("    DeadTrans {{ accent: {:#x}, base: {:#x}, composed: {:#x} }},\n", entry.accent, entry.base, entry.composed); }
    out += "] }\n"; out
}

/// The kernel's layout tests read the German and French records from
/// fixtures; the live keymap of this host must still describe exactly those.
/// `KEYMAP_FIXTURE_WRITE=1` rewrites them from this host's XKB data.
#[test]
fn german_and_french_records_match_the_kernel_fixtures() {
    for (layout, path) in [("de", "xkb_de.rs.in"), ("fr", "xkb_fr.rs.in")] {
        let live = record(layout, "");
        assert_eq!(live.layouts.len(), 1);
        let text = fixture(&live.layouts[0]);
        let file = format!("{}/../../../crates/kernel/syscall/src/nt_compositor/tests/fixtures/{path}", env!("CARGO_MANIFEST_DIR"));
        if std::env::var("KEYMAP_FIXTURE_WRITE").is_ok_and(|value| value == "1") { std::fs::write(&file, &text).unwrap(); }
        assert_eq!(std::fs::read_to_string(&file).unwrap(), text, "{layout} keymap differs from its fixture");
    }
}

/// What the live German keymap states for the keys the layout tests rely on.
#[test]
fn a_german_keymap_states_altgr_levels_umlauts_and_a_dead_circumflex() {
    let live = record("de", "");
    let de = &live.layouts[0];
    let key = |scan: u16| de.keys.iter().find(|key| key.scan == scan).copied().unwrap();
    assert_eq!(key(0x10).plain, [b'q' as u32, b'Q' as u32, b'@' as u32, 0x3a9]);
    assert_eq!(key(0x10).caps[0], b'Q' as u32);
    assert_eq!(key(0x28).plain[..2], [0xe4, 0xc4]);
    assert_eq!(key(0x29).plain[0], DEAD | b'^' as u32);
    assert!(de.dead.contains(&DeadTrans { accent: b'^' as u32, base: b'e' as u32, composed: 0xea }));
    assert!(!de.keys.iter().any(|key| key.scan == 0x100));
}

/// Two groups describe two layouts; the rules-names property names them.
#[test]
fn groups_are_layouts_and_the_rules_property_names_them() {
    assert_eq!(rules_layout_names(b"evdev\0pc105\0de,fr\0nodeadkeys,\0grp:alt_shift_toggle\0"), vec![b"de:nodeadkeys".to_vec(), b"fr".to_vec()]);
    assert_eq!(rules_layout_names(b"evdev\0pc105\0us\0\0\0"), vec![b"us".to_vec()]);
    assert_eq!(rules_layout_names(b""), Vec::<Vec<u8>>::new());
    let two = record("de,fr", "");
    assert_eq!(two.layouts.iter().map(|layout| layout.name.clone()).collect::<Vec<_>>(), vec![b"de".to_vec(), b"fr".to_vec()]);
    assert!(two.encode().is_ok());
}
