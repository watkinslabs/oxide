//! The display's XKB keymap as the keymap record states it: for every group,
//! what each physical key types at each level with Caps Lock off and on, and
//! the compositions its dead keys make. The kernel builds its keyboard layouts
//! from this; nothing here decides a virtual key or a key message.
//!
//! Levels follow the record: plain, Shift, level three, Shift + level three.
//! Level three is the `Mod5` modifier. A keypad key states its Num Lock level.
//! A dead key states the accent its own double press composes; its
//! compositions come from the compose table of the session's locale.

use std::ffi::CStr;
use crate::ffi::{self, XkbComposeTable, XkbKeymap, XkbState};
use crate::keyboard::evdev_x11_scan;
use syscall::nt_compositor::keymap::{DeadTrans, Key, Keymap, Layout, DEAD, LEVELS, MAX_DEAD};

const XKB_MOD_INVALID: u32 = 0xffff_ffff;
const COMPOSE_COMPOSED: i32 = 2;
/// Dead keysyms occupy this range.
const DEAD_FIRST: u32 = 0xfe50;
const DEAD_LAST: u32 = 0xfe93;
const XK_SPACE: u32 = 0x20;
/// Keypad keys whose level depends on Num Lock.
const KEYPAD_SCANS: [u32; 11] = [0x47, 0x48, 0x49, 0x4b, 0x4c, 0x4d, 0x4f, 0x50, 0x51, 0x52, 0x53];
const DEFAULT_LAYOUT: &[u8] = b"us";

/// # C: O(1)
fn is_dead(sym: u32) -> bool { (DEAD_FIRST..=DEAD_LAST).contains(&sym) }

/// One modifier's mask in this keymap, or zero when it has none.
/// # C: O(N_mods)
fn mask(keymap: *mut XkbKeymap, name: &CStr) -> u32 {
    // SAFETY: xkb_keymap_mod_get_index reads a live keymap and a NUL-terminated name.
    let index = unsafe { ffi::xkb_keymap_mod_get_index(keymap, name.as_ptr()) };
    if index == XKB_MOD_INVALID || index >= 32 { 0 } else { 1 << index }
}

/// Character a composed sequence of two keysyms makes, or zero.
/// # C: O(compose lookup)
fn compose(table: *mut XkbComposeTable, first: u32, second: u32) -> u32 {
    if table.is_null() { return 0; }
    // SAFETY: xkb_compose_state_new borrows the live table and returns an owned state.
    let state = unsafe { ffi::xkb_compose_state_new(table, 0) };
    if state.is_null() { return 0; }
    // SAFETY: the owned compose state is fed, read and released exactly once here.
    let out = unsafe {
        ffi::xkb_compose_state_feed(state, first); ffi::xkb_compose_state_feed(state, second);
        let out = if ffi::xkb_compose_state_get_status(state) == COMPOSE_COMPOSED { ffi::xkb_keysym_to_utf32(ffi::xkb_compose_state_get_one_sym(state)) } else { 0 };
        ffi::xkb_compose_state_unref(state); out
    };
    out
}

/// The accent a dead keysym shows on its own: what pressing it twice
/// composes, else what it composes with a space. # C: O(compose lookup)
fn accent(table: *mut XkbComposeTable, dead: u32) -> u32 {
    let doubled = compose(table, dead, dead);
    if doubled != 0 { doubled } else { compose(table, dead, XK_SPACE) }
}

/// Modifier masks the levels are read under.
struct Masks { shift: u32, lock: u32, level_three: u32, num: u32 }

/// One group of the keymap as a record layout. # C: O(N_keycodes * LEVELS + N_dead * N_syms)
fn layout(keymap: *mut XkbKeymap, state: *mut XkbState, group: u32, masks: &Masks, name: &[u8], table: *mut XkbComposeTable) -> Layout {
    // SAFETY: the keycode range is read from the live keymap.
    let (min, max) = unsafe { (ffi::xkb_keymap_min_keycode(keymap), ffi::xkb_keymap_max_keycode(keymap)) };
    let mut keys = Vec::new(); let mut syms = vec![XK_SPACE]; let mut deads = Vec::new();
    for keycode in min..=max {
        let Some(scan) = evdev_x11_scan(keycode) else { continue; };
        let extra = if KEYPAD_SCANS.contains(&scan) { masks.num } else { 0 };
        let mut level = |mods: u32| -> u32 {
            // SAFETY: the private state is set to one modifier/group combination and read for a valid keycode.
            let (sym, utf32) = unsafe {
                ffi::xkb_state_update_mask(state, 0, 0, mods | extra, 0, 0, group);
                (ffi::xkb_state_key_get_one_sym(state, keycode), ffi::xkb_state_key_get_utf32(state, keycode))
            };
            if is_dead(sym) { if !deads.contains(&sym) { deads.push(sym); } return DEAD | accent(table, sym); }
            if utf32 != 0 && !syms.contains(&sym) { syms.push(sym); }
            utf32
        };
        let combos = [0, masks.shift, masks.level_three, masks.shift | masks.level_three];
        let mut key = Key { scan: scan as u16, plain: [0; LEVELS], caps: [0; LEVELS] };
        for (index, mods) in combos.iter().enumerate() { key.plain[index] = level(*mods); key.caps[index] = level(*mods | masks.lock); }
        if key.plain.iter().chain(key.caps.iter()).any(|value| *value & !DEAD != 0) { keys.push(key); }
    }
    let mut dead = Vec::new();
    for sym in &deads {
        let accent = accent(table, *sym);
        if accent == 0 { continue; }
        for base in &syms {
            // SAFETY: keysym conversion reads no state.
            let base_char = unsafe { ffi::xkb_keysym_to_utf32(*base) };
            let composed = compose(table, *sym, *base);
            if base_char == 0 || composed == 0 || dead.len() >= MAX_DEAD { continue; }
            if !dead.iter().any(|entry: &DeadTrans| entry.accent == accent && entry.base == base_char) { dead.push(DeadTrans { accent, base: base_char, composed }); }
        }
    }
    Layout { name: name.to_vec(), keys, dead }
}

/// The keymap record of an XKB keymap. `names` are the groups'
/// `layout[:variant]` names, in group order; a group with none is named `us`.
/// `table` may be null, and then no dead key composes.
/// # C: O(N_groups * (N_keycodes * LEVELS + N_dead * N_syms))
pub fn describe(keymap: *mut XkbKeymap, names: &[Vec<u8>], active: u32, table: *mut XkbComposeTable) -> Option<Keymap> {
    let masks = Masks { shift: mask(keymap, c"Shift"), lock: mask(keymap, c"Lock"), level_three: mask(keymap, c"Mod5"), num: mask(keymap, c"Mod2") };
    // SAFETY: the group count is read from the live keymap.
    let groups = unsafe { ffi::xkb_keymap_num_layouts(keymap) }.min(syscall::nt_compositor::keymap::MAX_LAYOUTS as u32);
    // SAFETY: xkb_state_new borrows the live keymap and returns an owned state.
    let state = unsafe { ffi::xkb_state_new(keymap) };
    if state.is_null() || groups == 0 { return None; }
    let layouts = (0..groups).map(|group| {
        let name = names.get(group as usize).filter(|name| !name.is_empty()).map_or(DEFAULT_LAYOUT, |name| name.as_slice());
        layout(keymap, state, group, &masks, name, table)
    }).collect();
    // SAFETY: the owned private state is released once.
    unsafe { ffi::xkb_state_unref(state); }
    Some(Keymap { active: active.min(groups - 1), layouts })
}

/// Group names from the XKB rules-names property value: `rules\0model\0
/// layout\0variant\0options`, with comma-separated layouts and variants.
/// # C: O(N_value)
pub fn rules_layout_names(value: &[u8]) -> Vec<Vec<u8>> {
    let mut fields = value.split(|byte| *byte == 0);
    let (layouts, variants) = (fields.nth(2).unwrap_or(&[]), fields.next().unwrap_or(&[]));
    let mut variants = variants.split(|byte| *byte == b',');
    layouts.split(|byte| *byte == b',').filter(|layout| !layout.is_empty()).map(|layout| {
        let mut name = layout.to_vec();
        if let Some(variant) = variants.next().filter(|variant| !variant.is_empty()) { name.push(b':'); name.extend_from_slice(variant); }
        name
    }).collect()
}

#[cfg(test)]
#[path = "tests/keymap.rs"]
mod tests;
