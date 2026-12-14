// Session namespace, name case rule and walk statuses.

use super::*;

/// kernelbase opens `\Sessions\<PEB SessionId>\BaseNamedObjects` before any
/// named create; session 0's is the root `\BaseNamedObjects`, and `Global`,
/// `Local` and `Session` inside it lead where the server's initial namespace
/// leads them.
#[test]
fn session_zero_base_named_objects_reaches_the_root_directory_and_its_links() {
    let _ns = namespace_test_lock();
    let bno = resolve_symbolic_links_as(&session_base_named_objects(SYSTEM_SESSION), false).unwrap();
    assert_eq!(bno, BASE_NAMED_OBJECTS);
    assert!(lookup_directory(&bno).is_some());
    assert_eq!(resolve_symbolic_links_as("\\BaseNamedObjects\\Global\\b3916_x", false).unwrap(), "\\BaseNamedObjects\\b3916_x");
    assert_eq!(resolve_symbolic_links_as("\\BaseNamedObjects\\Local\\b3916_x", false).unwrap(), "\\BaseNamedObjects\\b3916_x");
    assert_eq!(resolve_symbolic_links_as("\\BaseNamedObjects\\Session\\0\\b3916_x", false).unwrap(), "\\BaseNamedObjects\\b3916_x");
    // A link reached twice in one walk is followed twice.
    assert_eq!(resolve_symbolic_links_as("\\BaseNamedObjects\\Global\\Global\\b3916_x", false).unwrap(), "\\BaseNamedObjects\\b3916_x");
}

#[test]
fn a_non_system_session_owns_its_directory_and_global_leaves_it() {
    let _ns = namespace_test_lock();
    let bno = resolve_symbolic_links_as(&session_base_named_objects(DEFAULT_SESSION), false).unwrap();
    assert_eq!(bno, "\\Sessions\\1\\BaseNamedObjects");
    assert_eq!(resolve_symbolic_links_as("\\Sessions\\1\\BaseNamedObjects\\Global\\g", false).unwrap(), "\\BaseNamedObjects\\g");
    assert_eq!(resolve_symbolic_links_as("\\Sessions\\1\\BaseNamedObjects\\Local\\l", false).unwrap(), "\\Sessions\\1\\BaseNamedObjects\\l");
    assert_eq!(resolve_symbolic_links_as("\\Sessions\\BNOLINKS\\1\\s", false).unwrap(), "\\Sessions\\1\\BaseNamedObjects\\s");
    assert!(lookup_directory("\\Sessions\\1\\Windows\\WindowStations").is_some());
    assert_eq!(resolve_symbolic_links("\\??\\GLOBALROOT\\Device").unwrap(), "\\Device");
    assert_eq!(resolve_symbolic_links("\\??\\Global\\CON").unwrap(), "\\Device\\ConDrv\\Console");
}

/// `Global\X` created twice through the session directory: one object, the
/// second create sees it existing.
#[test]
fn global_name_created_through_the_session_directory_is_one_object() {
    let _ns = namespace_test_lock();
    let path = resolve_symbolic_links_as("\\Sessions\\0\\BaseNamedObjects\\Global\\b3916_mutex", false).unwrap();
    let (first, state) = publish_as(&path, NtObject::new(NtObjectType::Mutant, next_object_id()), false);
    assert_eq!(state, NamedObjectState::Created);
    let path = resolve_symbolic_links_as("\\BaseNamedObjects\\Global\\b3916_mutex", false).unwrap();
    let (second, state) = publish_as(&path, NtObject::new(NtObjectType::Mutant, next_object_id()), false);
    assert_eq!(state, NamedObjectState::Existing);
    assert!(Arc::ptr_eq(&first, &second));
    unlink(&first);
}

/// Without `OBJ_CASE_INSENSITIVE` names differ by case; with it they meet.
/// The stored name takes its directory's spelling, so an exact lookup through
/// the directory finds an object created through another spelling of it.
#[test]
fn names_compare_exactly_unless_case_insensitive() {
    let _ns = namespace_test_lock();
    let (upper, state) = publish_as("\\BaseNamedObjects\\B3916Case", NtObject::new(NtObjectType::Event, next_object_id()), false);
    assert_eq!(state, NamedObjectState::Created);
    let (lower, state) = publish_as("\\BaseNamedObjects\\b3916case", NtObject::new(NtObjectType::Event, next_object_id()), false);
    assert_eq!(state, NamedObjectState::Created, "exact names differing in case are two names");
    assert!(!Arc::ptr_eq(&upper, &lower));
    let (again, state) = publish_as("\\BASENAMEDOBJECTS\\B3916Case", NtObject::new(NtObjectType::Event, next_object_id()), true);
    assert_eq!(state, NamedObjectState::Existing);
    assert!(Arc::ptr_eq(&again, &upper), "exact spelling wins an insensitive lookup");
    assert_eq!(lookup_as("\\basenamedobjects\\B3916Case", false).err(), Some(NameLookupError::PathNotFound));
    let (canonical, state) = publish_as("\\basenamedobjects\\B3916Spelled", NtObject::new(NtObjectType::Event, next_object_id()), true);
    assert_eq!(state, NamedObjectState::Created);
    assert_eq!(object_name(&canonical).as_deref(), Some("\\BaseNamedObjects\\B3916Spelled"));
    assert!(lookup_as("\\BaseNamedObjects\\B3916Spelled", false).is_ok());
    assert_eq!(resolve_symbolic_links_as("\\basenamedobjects\\global\\x", false).unwrap(), "\\basenamedobjects\\global\\x");
    for object in [upper, lower, canonical] { unlink(&object); }
}

/// Placement statuses: an absent last element is a free name, an absent
/// directory before it an absent path, a non-directory before it a type
/// mismatch for a create and an absent name for an open. `/`, `.` and `..`
/// are name characters.
#[test]
fn walk_tells_an_absent_name_from_an_absent_path() {
    let _ns = namespace_test_lock();
    assert_eq!(lookup_as("\\BaseNamedObjects\\b3916_absent", false).err(), Some(NameLookupError::NameNotFound));
    assert_eq!(lookup_as("\\b3916_no_dir\\leaf", false).err(), Some(NameLookupError::PathNotFound));
    let event = NtObject::new(NtObjectType::Event, next_object_id());
    assert_eq!(publish_as("\\b3916_no_dir\\leaf", event.clone(), false).1, NamedObjectState::ParentMissing);
    assert_eq!(publish_as("\\BaseNamedObjects\\b3916_ev", event.clone(), false).1, NamedObjectState::Created);
    assert_eq!(publish_as("\\BaseNamedObjects\\b3916_ev\\x", NtObject::new(NtObjectType::Event, next_object_id()), false).1,
        NamedObjectState::ParentNotDirectory);
    assert_eq!(lookup_as("\\BaseNamedObjects\\b3916_ev\\x", false).err(), Some(NameLookupError::NameNotFound));
    let (dotted, state) = publish_as("\\BaseNamedObjects\\App/1.0/..", NtObject::new(NtObjectType::Event, next_object_id()), false);
    assert_eq!(state, NamedObjectState::Created);
    assert!(lookup_as("\\BaseNamedObjects\\App/1.0/..", false).is_ok());
    assert_eq!(resolve_symbolic_links_as("\\BaseNamedObjects\\x\\\\y", false), Err(SymbolicLinkResolutionError::InvalidPath));
    unlink(&event); unlink(&dotted);
}

#[test]
fn kernel_memory_condition_events_are_seeded() {
    let _ns = namespace_test_lock();
    let low = lookup_object("\\KernelObjects\\LowMemoryCondition", NtObjectType::Event).unwrap();
    let high = lookup_object("\\KernelObjects\\HighMemoryCondition", NtObjectType::Event).unwrap();
    assert!(!low.event().unwrap().is_signaled());
    assert!(high.event().unwrap().is_signaled());
    assert!(lookup_object("\\KernelObjects\\CritSecOutOfMemoryEvent", NtObjectType::KeyedEvent).is_some());
    let root = lookup_directory("\\").unwrap();
    assert!(!directory_entries(&root).iter().any(|(name, _)| name.is_empty()), "the root does not list itself");
}
