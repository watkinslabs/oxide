//! Registration refusal order, versioned names, and which process may remove
//! or change a class.
use super::*;
use alloc::sync::Arc;

fn name(text: &str) -> Vec<u16> { text.encode_utf16().collect() }

const ATOM: u16 = MIN_STRING_ATOM + 5;

fn desc(text: &[u16]) -> ClassRegistration<'_> { ClassRegistration { atom: ATOM, module: 0x1_0000, ..ClassRegistration::new(text, 1) } }

#[test]
fn a_negative_extra_is_refused_before_the_duplicate_and_an_oversized_one_after() {
    let mut manager = WindowManager::new();
    let cls = name("Dup");
    manager.register_class_desc(desc(&cls)).unwrap();
    assert_eq!(manager.register_class_desc(ClassRegistration { cb_wnd_extra: -1, ..desc(&cls) }), Err(WindowError::InvalidParameter));
    assert_eq!(manager.register_class_desc(ClassRegistration { cb_wnd_extra: MAX_CLASS_EXTRA + 1, ..desc(&cls) }), Err(WindowError::ClassExists));
    assert_eq!(manager.register_class_desc(ClassRegistration { cb_cls_extra: MAX_CLASS_EXTRA + 1, ..desc(&name("New")) }), Err(WindowError::InvalidParameter));
}

#[test]
fn a_versioned_class_answers_its_unprefixed_name_and_atom() {
    let mut manager = WindowManager::new();
    let full = name("6.0!Button");
    let base_atom = MIN_STRING_ATOM + 9;
    let reported = manager.register_class_desc(ClassRegistration { name_offset: 4, info_atom: base_atom, ..desc(&full) }).unwrap();
    assert_eq!(reported, base_atom);
    let window = manager.create_class_from(7, None, &full, 0).unwrap();
    assert_eq!(manager.class_name(window), Some(name("Button").as_slice()));
    assert_eq!(manager.class_long(window, GCW_ATOM, 2), Ok(u64::from(base_atom)));
    assert_eq!(manager.class_description_by_atom(ATOM).map(|class| class.atom), Some(base_atom));
    // Positive control: an unversioned class answers its whole name and atom.
    let plain = name("Plain");
    assert_eq!(manager.register_class_desc(ClassRegistration { atom: ATOM + 1, ..desc(&plain) }), Ok(ATOM + 1));
    let window = manager.create_class_from(7, None, &plain, 0).unwrap();
    assert_eq!(manager.class_name(window), Some(plain.as_slice()));
}

#[test]
fn another_process_window_of_a_same_named_class_does_not_block_removal() {
    let desktop = Arc::new(DesktopWindows::new(handle_space::FIRST_OWNER_BLOCK));
    let (first, second) = (WindowView::new(Arc::clone(&desktop)), WindowView::new(Arc::clone(&desktop)));
    let cls = name("Shared");
    { let mut state = second.lock(); state.register_class_desc(desc(&cls)).unwrap(); state.create_class_from(9, None, &cls, 0).unwrap(); }
    let mut state = first.lock();
    state.register_class_desc(desc(&cls)).unwrap();
    assert!(state.unregister_class_from(&cls, 0x1_0000).is_ok());
    // Positive control: this process's own window does block it.
    state.register_class_desc(desc(&cls)).unwrap();
    state.create_class_from(7, None, &cls, 0).unwrap();
    assert_eq!(state.unregister_class_from(&cls, 0x1_0000).map(|class| class.atom), Err(WindowError::ClassInUse));
}

#[test]
fn a_class_is_changed_only_by_its_own_process() {
    let desktop = Arc::new(DesktopWindows::new(handle_space::FIRST_OWNER_BLOCK));
    let (first, second) = (WindowView::new(Arc::clone(&desktop)), WindowView::new(Arc::clone(&desktop)));
    let cls = name("Owned");
    let foreign = { let mut state = second.lock(); state.register_class_desc(desc(&cls)).unwrap(); state.create_class_from(9, None, &cls, 0).unwrap() };
    let mut state = first.lock();
    assert_eq!(state.set_class_long_as(foreign, GCLP_WNDPROC, 0x5000, 8, false), Err(LongPtrError::AccessDenied));
    assert_eq!(state.exchange_class_menu_name(foreign, 0x77), Err(LongPtrError::AccessDenied));
    assert!(state.class_long(foreign, GCL_STYLE, 4).is_ok(), "reading another process's class is allowed");
    state.register_class_desc(desc(&cls)).unwrap();
    let mine = state.create_class_from(7, None, &cls, 0).unwrap();
    assert_eq!(state.set_class_long_as(mine, GCL_CBWNDEXTRA, 4097, 4, false), Err(LongPtrError::InvalidParameter));
    assert_eq!(state.set_class_long_as(mine, GCL_CBWNDEXTRA, 4096, 4, false), Ok(0));
    assert!(state.set_class_long_as(mine, GCLP_WNDPROC, 0x5000, 8, false).is_ok());
}

#[test]
fn a_window_search_matches_a_versioned_class_by_its_base_atom_only() {
    let mut manager = WindowManager::new();
    let full = name("4.3.2.1!WineTestClass");
    let base = MIN_STRING_ATOM + 9;
    manager.register_class_desc(ClassRegistration { name_offset: 8, info_atom: base, ..desc(&full) }).unwrap();
    let window = manager.create_class_from(7, None, &full, 0).unwrap();
    assert_eq!(manager.find_child(None, None, base, None), Some(window));
    // The full name's own atom names no window: a search by the versioned
    // spelling finds nothing.
    assert_eq!(manager.find_child(None, None, ATOM, None), None);
    // Positive control: an unversioned class is found by its one atom.
    let plain = name("Plain");
    manager.register_class_desc(ClassRegistration { atom: ATOM + 1, ..desc(&plain) }).unwrap();
    let other = manager.create_class_from(7, None, &plain, 0).unwrap();
    assert_eq!(manager.find_child(None, None, ATOM + 1, None), Some(other));
}

#[test]
fn search_and_base_atoms_read_integral_names_as_their_own_atom() {
    let table = |name: &[u16]| (name == self::name("WineTestClass").as_slice()).then_some(MIN_STRING_ATOM + 3);
    assert_eq!(search_atom(&name("#1234"), table), Some(1234));
    assert_eq!(search_atom(&name("WineTestClass"), table), Some(MIN_STRING_ATOM + 3));
    assert_eq!(search_atom(&name("4.3.2.1!WineTestClass"), table), None);
    let mut added = false;
    assert_eq!(base_atom(&name("#1234"), |_| { added = true; Some(MIN_STRING_ATOM) }), Some(1234));
    assert!(!added, "an integral base name takes no table reference");
    assert_eq!(base_atom(&name("Button"), |_| Some(MIN_STRING_ATOM + 4)), Some(MIN_STRING_ATOM + 4));
}
