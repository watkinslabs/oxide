//! Keying a registration by name and module: two modules registering one name
//! get two classes, a global class answers any module, and unregistration
//! refuses a class another module owns or a class with a live window.
use super::super::*;

const NAME: [u16; 3] = [b'B' as u16, b'T' as u16, b'N' as u16];
const MOD_A: u64 = 0x0001_0000;
const MOD_B: u64 = 0x0002_0000;

/// The user-atom-table atom of `NAME`: one name has one atom, whoever registers it.
const NAME_ATOM: u16 = MIN_STRING_ATOM + 1;

fn local(module: u64, wndproc: u64) -> ClassRegistration<'static> {
    ClassRegistration { module, atom: NAME_ATOM, ..ClassRegistration::new(&NAME, wndproc) }
}

#[test]
fn two_modules_registering_one_name_get_two_classes() {
    let mut manager = WindowManager::new();
    let first = manager.register_class_desc(local(MOD_A, 0x1000)).unwrap();
    let second = manager.register_class_desc(local(MOD_B, 0x2000)).unwrap();
    assert_eq!((first, second), (NAME_ATOM, NAME_ATOM), "the class atom is the name's atom");
    assert_eq!(manager.class_wndproc_from(&NAME, MOD_A), Some(0x1000));
    assert_eq!(manager.class_wndproc_from(&NAME, MOD_B), Some(0x2000));
    // Positive control: the same module twice is still a duplicate.
    assert_eq!(manager.register_class_desc(local(MOD_A, 0x3000)), Err(WindowError::ClassExists));
}

#[test]
fn a_lookup_naming_no_module_takes_the_first_class() {
    let mut manager = WindowManager::new();
    manager.register_class_desc(local(MOD_A, 0x1000)).unwrap();
    manager.register_class_desc(local(MOD_B, 0x2000)).unwrap();
    assert!(manager.class_wndproc(&NAME).is_some());
    assert_eq!(manager.class_wndproc_from(&NAME, 0x0003_0000), None);
}

#[test]
fn a_global_class_is_found_without_an_instance_match() {
    let mut manager = WindowManager::new();
    let atom = manager.register_class_desc(ClassRegistration { style: CS_GLOBALCLASS, ..local(MOD_A, 0x1000) }).unwrap();
    assert_eq!(manager.find_class(&NAME, MOD_B).map(|class| class.atom), Some(atom));
    assert_eq!(manager.find_class_by_atom(atom, MOD_B).map(|class| class.atom), Some(atom));
    // A builtin registration is global whatever its style says.
    let other = [b'E' as u16];
    manager.register_class_desc(ClassRegistration { builtin: true, module: MOD_A, atom: NAME_ATOM + 1, ..ClassRegistration::new(&other, 0x4000) }).unwrap();
    assert_eq!(manager.class_wndproc_from(&other, MOD_B), Some(0x4000));
    // Positive control: the same registration without the global marks is
    // invisible from the other module.
    let third = [b'F' as u16];
    manager.register_class_desc(ClassRegistration { module: MOD_A, atom: NAME_ATOM + 2, ..ClassRegistration::new(&third, 0x5000) }).unwrap();
    assert_eq!(manager.class_wndproc_from(&third, MOD_B), None);
}

#[test]
fn a_module_sharing_the_high_bits_reaches_a_local_class() {
    // A 32-bit module handle matches on its high bits alone; a 16-bit one,
    // whose high bits are zero, never does.
    assert!(instance_matches(MOD_A | 0x40, true, MOD_A | 0x80));
    assert!(!instance_matches(MOD_A, true, MOD_B));
    assert!(!instance_matches(0x0040, true, 0x0080));
    assert!(instance_matches(MOD_A, false, MOD_B));
    assert!(instance_matches(MOD_A, true, 0));
}

#[test]
fn unregistering_from_the_wrong_module_is_refused() {
    let mut manager = WindowManager::new();
    manager.register_class_desc(local(MOD_A, 0x1000)).unwrap();
    assert_eq!(manager.unregister_class_from(&NAME, MOD_B).map(|class| class.atom), Err(WindowError::NoSuchClass));
    // Positive control: the registering module removes it.
    assert_eq!(manager.unregister_class_from(&NAME, MOD_A).map(|class| class.atom), Ok(NAME_ATOM));
    assert_eq!(manager.class_wndproc_from(&NAME, MOD_A), None);
}

#[test]
fn a_live_window_blocks_unregistration() {
    let mut manager = WindowManager::new();
    manager.register_class_desc(local(MOD_A, 0x1000)).unwrap();
    let window = manager.create_class_from(7, None, &NAME, MOD_A).unwrap();
    assert_eq!(manager.unregister_class_from(&NAME, MOD_A).map(|class| class.atom), Err(WindowError::ClassInUse));
    manager.destroy(window).unwrap();
    assert_eq!(manager.unregister_class_from(&NAME, MOD_A).map(|class| class.atom), Ok(NAME_ATOM));
}

#[test]
fn an_extra_request_outside_the_admitted_range_is_refused() {
    let mut manager = WindowManager::new();
    assert!(extra_size_admitted(MAX_CLASS_EXTRA));
    assert!(!extra_size_admitted(MAX_CLASS_EXTRA + 1));
    assert!(!extra_size_admitted(-1));
    assert_eq!(manager.register_class_desc(ClassRegistration { cb_cls_extra: MAX_CLASS_EXTRA + 1, ..local(MOD_A, 1) }), Err(WindowError::InvalidParameter));
    assert_eq!(manager.register_class_desc(ClassRegistration { cb_cls_extra: -1, ..local(MOD_A, 1) }), Err(WindowError::InvalidParameter));
    assert!(manager.register_class_desc(ClassRegistration { cb_cls_extra: MAX_CLASS_EXTRA, ..local(MOD_A, 1) }).is_ok());
}

/// Creation names a dead parent before an unknown class, and an unknown class
/// is its own error rather than a missing window.
#[test]
fn creation_reports_a_dead_parent_before_an_unknown_class() {
    let mut manager = WindowManager::new();
    let atom = manager.register_class_desc(local(MOD_A, 0x1000)).unwrap();
    let dead = manager.create_class_atom(7, None, atom).unwrap();
    manager.destroy(dead).unwrap();
    const UNKNOWN: [u16; 1] = [b'Q' as u16];
    assert_eq!(manager.create_class_from(7, Some(dead), &UNKNOWN, 0), Err(WindowError::InvalidParent));
    assert_eq!(manager.create_class_atom(7, Some(dead), atom.wrapping_add(1)), Err(WindowError::InvalidParent));
    assert_eq!(manager.create_class_from(7, None, &UNKNOWN, 0), Err(WindowError::NoSuchClass));
    assert_eq!(manager.create_class_atom(7, None, atom.wrapping_add(1)), Err(WindowError::NoSuchClass));
    assert!(manager.create_class_atom(7, None, atom).is_ok());
}

/// A string name with no atom from the user atom table is not registered:
/// the class atom has one owner. An integral name is its own atom.
#[test]
fn a_string_class_needs_its_user_table_atom() {
    let mut manager = WindowManager::new();
    assert_eq!(manager.register_class_desc(ClassRegistration::new(&NAME, 1)), Err(WindowError::InvalidParameter));
    let integral = [b'#' as u16, b'3' as u16, b'2' as u16, b'7' as u16, b'7' as u16, b'0' as u16];
    assert_eq!(manager.register_class_desc(ClassRegistration::new(&integral, 1)), Ok(32770));
}

/// Class, message and property names share one table: a class name's atom
/// reads back as the name, and the slot lives while any holder remains.
#[test]
fn class_atoms_come_from_the_user_atom_table_and_read_back_as_their_name() {
    let mut atoms = UserAtomTable::new();
    let message = atoms.register(&[b'M' as u16]).unwrap();
    let class = atoms.add_class_atom(&NAME).unwrap();
    assert_ne!(class, message, "a class atom never names a message");
    assert_eq!(atoms.name(class), Some(&NAME[..]));
    assert_eq!(atoms.add_class_atom(&NAME), Some(class), "a second registration of the name shares its atom");
    atoms.release_class_atom(class);
    assert_eq!(atoms.name(class), Some(&NAME[..]), "one reference remains");
    atoms.release_class_atom(class);
    assert_eq!(atoms.name(class), None, "the last reference frees the name");
}

/// An exiting process's classes leave with it, and the class references its
/// registrations took in the user atom table come back: the name goes once
/// nothing else holds it.
#[test]
fn an_exiting_process_returns_its_class_atoms() {
    let mut atoms = UserAtomTable::new();
    let mut manager = WindowManager::new();
    let atom = atoms.add_class_atom(&NAME).unwrap();
    manager.register_class_desc(ClassRegistration { atom, ..ClassRegistration::new(&NAME, 1) }).unwrap();
    let window = manager.create_class_atom(7, None, atom).unwrap();
    let classes = manager.take_classes();
    assert_eq!(classes.iter().map(|class| class.atom).collect::<Vec<_>>(), [atom], "a live window does not hold a class of an exiting process");
    assert_eq!(manager.class_name(window), None);
    for class in classes { atoms.release_class_atom(class.atom); }
    assert_eq!(atoms.name(atom), None);
}

/// Another process's class is found by name through the shared table
/// without taking a reference (FindWindow from another process).
#[test]
fn a_class_name_is_found_in_the_user_atom_table_without_adding_it() {
    let mut atoms = UserAtomTable::new();
    assert_eq!(atoms.find(&NAME), None);
    let atom = atoms.add_class_atom(&NAME).unwrap();
    let lower: Vec<u16> = NAME.iter().map(|unit| if (b'A' as u16..=b'Z' as u16).contains(unit) { unit + 32 } else { *unit }).collect();
    assert_eq!(atoms.find(&lower), Some(atom), "names compare without case");
    atoms.release_class_atom(atom);
    assert_eq!(atoms.find(&NAME), None, "find took no reference");
}

/// No application class may be registered for the window-manager module;
/// its own builtin registrations may, and before that module is known every
/// registration may.
#[test]
fn only_a_builtin_registration_may_name_the_window_manager_module() {
    const USER: u64 = 0x1_8000_0000;
    assert!(!module_may_register(false, USER, Some(USER)));
    assert!(module_may_register(true, USER, Some(USER)));
    assert!(module_may_register(false, 0x1_4000_0000, Some(USER)));
    assert!(module_may_register(false, USER, None));
}
