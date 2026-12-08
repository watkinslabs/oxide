//! The small icon a class derives from its large one when none was
//! registered: reported by the query and GCLP_HICONSM, replaced whenever
//! either icon changes, never answered as the previous GCLP_HICONSM value.
use super::*;
use crate::win32_window::{small_icon_source, ClassRegistration, WindowManager};

const ICON: u64 = 0x10;
const DERIVED: u64 = 0x20;

fn manager(icon: u64, icon_sm: u64, icon_internal: u64) -> (WindowManager, super::super::WindowId, u16) {
    let mut manager = WindowManager::new();
    let name = [b'I' as u16, b'c' as u16, b'o' as u16, b'n' as u16];
    let atom = manager.register_class_desc(ClassRegistration { icon, icon_sm, icon_internal,
        atom: crate::win32_window::MIN_STRING_ATOM + 1, ..ClassRegistration::new(&name, 0xdead_beef) }).unwrap();
    let window = manager.create_class_atom(1, None, atom).unwrap();
    (manager, window, atom)
}

#[test]
fn only_a_class_without_a_small_icon_derives_one() {
    assert_eq!(small_icon_source(ICON, 0), ICON);
    assert_eq!(small_icon_source(ICON, 0x30), 0);
    assert_eq!(small_icon_source(0, 0), 0);
}

#[test]
fn the_derived_icon_is_reported_where_no_small_icon_was_registered() {
    let (manager, window, atom) = manager(ICON, 0, DERIVED);
    assert_eq!(manager.class_long_for(window, GCLP_HICONSM, 8), Ok(DERIVED));
    assert_eq!(manager.class_description_by_atom(atom).unwrap().icon_sm, DERIVED);
}

#[test]
fn a_registered_small_icon_wins_over_any_derived_one() {
    let (manager, window, atom) = manager(ICON, 0x30, 0);
    assert_eq!(manager.class_long_for(window, GCLP_HICONSM, 8), Ok(0x30));
    assert_eq!(manager.class_description_by_atom(atom).unwrap().icon_sm, 0x30);
}

/// Setting a small icon answers the registered one (zero), not the derived
/// one, and retires the derived icon with nothing to derive in its place.
#[test]
fn setting_a_small_icon_retires_the_derived_one() {
    let (mut manager, window, _) = manager(ICON, 0, DERIVED);
    assert_eq!(manager.set_class_long(window, GCLP_HICONSM, 0x40, 8), Ok(0));
    assert_eq!(manager.retire_internal_icon(window), Ok((DERIVED, 0)));
    assert_eq!(manager.class_long_for(window, GCLP_HICONSM, 8), Ok(0x40));
}

/// Clearing the small icon derives again from the large one; clearing the
/// large one leaves nothing to derive from.
#[test]
fn clearing_icons_rederives_from_whatever_large_icon_remains() {
    let (mut manager, window, _) = manager(ICON, 0x40, 0);
    manager.set_class_long(window, GCLP_HICONSM, 0, 8).unwrap();
    assert_eq!(manager.retire_internal_icon(window), Ok((0, ICON)));
    assert_eq!(manager.set_internal_icon(window, DERIVED), Ok(0));
    assert_eq!(manager.class_long_for(window, GCLP_HICONSM, 8), Ok(DERIVED));
    manager.set_class_long(window, GCLP_HICON, 0, 8).unwrap();
    assert_eq!(manager.retire_internal_icon(window), Ok((DERIVED, 0)));
    assert_eq!(manager.class_long_for(window, GCLP_HICONSM, 8), Ok(0));
}
