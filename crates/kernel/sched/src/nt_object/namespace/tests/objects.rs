use super::*;
use super::super::NtSection;

/// Directory listings clone an Arc of every child they visit: a listing in one
/// test would otherwise hold a sibling test's object past its last handle, so
/// the namespace tests that assert unlink-on-last-close run one at a time.
pub(super) fn namespace_test_lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

#[test]
fn seeded_namespace_resolves_standard_directories_case_insensitively() {
    let _ns = namespace_test_lock();
    let object = lookup_directory("\\knowndlls").unwrap();
    assert_eq!(object.kind(), NtObjectType::Directory);
    assert_eq!(directory_path(&object).as_deref(), Some("\\KnownDlls"));
}

#[test]
fn root_lists_only_immediate_directory_children() {
    let _ns = namespace_test_lock();
    let root = lookup_directory("\\").unwrap();
    let entries = directory_entries(&root);
    assert!(entries.iter().any(|(name, kind)| name == "KnownDlls" && kind == "Directory"));
    assert!(!entries.iter().any(|(name, _)| name == "Windows\\x"));
}

#[test]
fn unknown_directory_does_not_create_namespace_state() {
    let _ns = namespace_test_lock();
    assert!(lookup_directory("\\NoSuchDirectory").is_none());
}

#[test]
fn a_same_id_foreign_object_is_not_a_namespace_directory() {
    let _ns = namespace_test_lock();
    let table = super::super::NtHandleTable::new();
    let foreign = table.new_object(NtObjectType::Directory);
    assert!(directory_path(&foreign).is_none());
}

#[test]
fn opening_a_seeded_directory_returns_a_queryable_process_handle() {
    let _ns = namespace_test_lock();
    let table = super::super::NtHandleTable::new();
    let handle = table.open_directory("\\KnownDlls", 1).unwrap();
    let object = table.get(handle, 1).unwrap();
    assert_eq!(object.kind(), NtObjectType::Directory);
    assert_eq!(directory_path(&object).as_deref(), Some("\\KnownDlls"));
}

#[test]
fn published_object_name_is_canonical_and_unnamed_objects_have_none() {
    let _ns = namespace_test_lock();
    let named = lookup_directory("\\KnownDlls").unwrap();
    assert_eq!(object_name(&named).as_deref(), Some("\\KnownDlls"));
    let unnamed = NtObject::new(NtObjectType::Event, 9901);
    assert_eq!(object_name(&unnamed), None);
}

#[test]
fn named_event_creation_reuses_identity_and_rejects_type_collision() {
    let _ns = namespace_test_lock();
    let path = "\\BaseNamedObjects\\f1450_event";
    let (first, first_state) = create_event(path, false, false);
    let (second, second_state) = create_event(path, true, true);
    assert_eq!(first_state, NamedObjectState::Created);
    assert_eq!(second_state, NamedObjectState::Existing);
    assert!(core::ptr::eq(first.as_ref(), second.as_ref()));
    assert_eq!(directory_entries(&lookup_directory("\\BaseNamedObjects").unwrap())
        .iter().find(|(name, _)| name == "f1450_event").map(|(_, kind)| kind.as_str()), Some("Event"));
    let (other, collision) = create_event(path, false, false);
    assert!(core::ptr::eq(first.as_ref(), other.as_ref()));
    assert_eq!(collision, NamedObjectState::Existing);
    let (directory, mismatch) = create_event("\\KnownDlls", false, false);
    assert_eq!(directory.kind(), NtObjectType::Directory);
    assert_eq!(mismatch, NamedObjectState::TypeMismatch);
}

#[test]
fn named_semaphore_creation_reuses_identity_and_reports_as_semaphore() {
    let _ns = namespace_test_lock();
    let path = "\\BaseNamedObjects\\f1452_semaphore";
    let (first, first_state) = create_semaphore(path, 1, 2);
    let (second, second_state) = create_semaphore(path, 0, 4);
    assert_eq!(first_state, NamedObjectState::Created);
    assert_eq!(second_state, NamedObjectState::Existing);
    assert!(core::ptr::eq(first.as_ref(), second.as_ref()));
    assert_eq!(first.kind(), NtObjectType::Semaphore);
    assert_eq!(directory_entries(&lookup_directory("\\BaseNamedObjects").unwrap())
        .iter().find(|(name, _)| name == "f1452_semaphore").map(|(_, kind)| kind.as_str()), Some("Semaphore"));
}

#[test]
fn temporary_named_object_name_survives_until_last_handle_closes() {
    let _ns = namespace_test_lock();
    let path = "\\BaseNamedObjects\\f1477_temporary_event";
    let (object, state) = create_event(path, false, false);
    assert_eq!(state, NamedObjectState::Created);
    let table = super::super::NtHandleTable::new();
    let first = table.insert(object.clone(), 0x0001_0000).unwrap();
    let second = table.insert(object.clone(), 0x0001_0000).unwrap();
    make_temporary(&object);
    assert!(lookup_object(path, NtObjectType::Event).is_some());
    assert!(table.close(first));
    assert!(lookup_object(path, NtObjectType::Event).is_some());
    assert!(table.close(second));
    assert!(lookup_object(path, NtObjectType::Event).is_some(), "the caller's reference keeps the name");
    drop(object);
    assert!(lookup_object(path, NtObjectType::Event).is_none());
}

/// A second process opening a named object must not lose it when the
/// first process closes its own handle. Handle lifetime is the object's,
/// not one handle table's: the two tables here are two processes.
#[test]
fn one_process_closing_its_handle_does_not_unlink_an_object_another_still_holds() {
    let _ns = namespace_test_lock();
    let path = "\\BaseNamedObjects\\b3613_two_process_event";
    let (object, state) = create_event(path, false, false);
    assert_eq!(state, NamedObjectState::Created);
    make_temporary(&object);
    let first_process = super::super::NtHandleTable::new();
    let second_process = super::super::NtHandleTable::new();
    let first = first_process.insert(object.clone(), 0x0001_0000).unwrap();
    // The second process opens the same name and gets the same identity.
    let (reopened, state) = create_event(path, false, false);
    assert_eq!(state, NamedObjectState::Existing);
    assert!(Arc::ptr_eq(&reopened, &object));
    let second = second_process.insert(reopened, 0x0001_0000).unwrap();
    assert!(first_process.close(first));
    assert!(lookup_object(path, NtObjectType::Event).is_some(), "the second process still holds it");
    assert!(second_process.close(second));
    drop(object);
    assert!(lookup_object(path, NtObjectType::Event).is_none());
}

/// A process exiting takes its whole handle table with it, and that must
/// not unlink what another process still holds either.
#[test]
fn a_process_exiting_does_not_unlink_an_object_another_process_still_holds() {
    let _ns = namespace_test_lock();
    let path = "\\BaseNamedObjects\\b3613_exiting_process_event";
    let (object, _) = create_event(path, false, false);
    make_temporary(&object);
    let survivor = super::super::NtHandleTable::new();
    let survivor_handle = survivor.insert(object.clone(), 0x0001_0000).unwrap();
    {
        let exiting = super::super::NtHandleTable::new();
        exiting.insert(object.clone(), 0x0001_0000).unwrap();
    }
    assert!(lookup_object(path, NtObjectType::Event).is_some());
    assert!(survivor.close(survivor_handle));
    drop(object);
    assert!(lookup_object(path, NtObjectType::Event).is_none());
}

#[test]
fn permanent_named_object_survives_final_handle_until_made_temporary() {
    let _ns = namespace_test_lock();
    let path = "\\BaseNamedObjects\\f1477_permanent";
    let (object, state) = create_event(path, false, false);
    assert_eq!(state, NamedObjectState::Created);
    let table = super::super::NtHandleTable::new();
    let handle = table.insert(object, 0x0001_0000).unwrap();
    let retained = lookup_object(path, NtObjectType::Event).unwrap();
    make_permanent(&retained);
    assert!(table.close(handle));
    assert!(lookup_object(path, NtObjectType::Event).is_some());
    let reopened = lookup_object(path, NtObjectType::Event).unwrap();
    let handle = table.insert(reopened.clone(), 0x0001_0000).unwrap();
    make_temporary(&reopened);
    assert!(table.close(handle));
    drop((reopened, retained));
    assert!(lookup_object(path, NtObjectType::Event).is_none());
}

fn section_memory(pages: usize) -> crate::nt_object::SectionMemory {
    let list: alloc::vec::Vec<u64> = (0..pages as u64).map(|page| page * 4096).collect();
    crate::nt_object::SectionMemory::new(alloc::sync::Arc::from(list), alloc::sync::Arc::new(()))
}

#[test]
fn named_section_publication_reuses_identity_and_reports_as_section() {
    let _ns = namespace_test_lock();
    let path = "\\BaseNamedObjects\\f1453_section";
    let first = NtObject::new_section(9001, NtSection::new(4096, section_memory(1)).unwrap());
    let second = NtObject::new_section(9002, NtSection::new(8192, section_memory(2)).unwrap());
    let (published, first_state) = publish(path, first.clone());
    let (reopened, second_state) = publish(path, second);
    assert_eq!(first_state, NamedObjectState::Created);
    assert_eq!(second_state, NamedObjectState::Existing);
    assert!(core::ptr::eq(published.as_ref(), reopened.as_ref()));
    assert_eq!(published.section().unwrap().size(), 4096);
    assert_eq!(directory_entries(&lookup_directory("\\BaseNamedObjects").unwrap())
        .iter().find(|(name, _)| name == "f1453_section").map(|(_, kind)| kind.as_str()), Some("Section"));
}

#[test]
fn named_mutant_publication_reuses_identity_and_reports_as_mutant() {
    let _ns = namespace_test_lock();
    let path = "\\BaseNamedObjects\\f1454_mutant";
    let first = NtObject::new_mutant(9101, None);
    let second = NtObject::new_mutant(9102, None);
    let (published, first_state) = publish(path, first);
    let (reopened, second_state) = publish(path, second);
    assert_eq!(first_state, NamedObjectState::Created);
    assert_eq!(second_state, NamedObjectState::Existing);
    assert!(core::ptr::eq(published.as_ref(), reopened.as_ref()));
    assert_eq!(published.kind(), NtObjectType::Mutant);
    assert_eq!(directory_entries(&lookup_directory("\\BaseNamedObjects").unwrap())
        .iter().find(|(name, _)| name == "f1454_mutant").map(|(_, kind)| kind.as_str()), Some("Mutant"));
}

#[test]
fn named_timer_publication_reuses_identity_and_reports_as_timer() {
    let _ns = namespace_test_lock();
    let path = "\\BaseNamedObjects\\f1455_timer";
    let first = NtObject::new_timer(9201, true);
    let second = NtObject::new_timer(9202, false);
    let (published, first_state) = publish(path, first);
    let (reopened, second_state) = publish(path, second);
    assert_eq!(first_state, NamedObjectState::Created);
    assert_eq!(second_state, NamedObjectState::Existing);
    assert!(core::ptr::eq(published.as_ref(), reopened.as_ref()));
    assert_eq!(published.kind(), NtObjectType::Timer);
    assert_eq!(directory_entries(&lookup_directory("\\BaseNamedObjects").unwrap())
        .iter().find(|(name, _)| name == "f1455_timer").map(|(_, kind)| kind.as_str()), Some("Timer"));
}

#[test]
fn named_symbolic_link_publication_reuses_identity_and_preserves_target() {
    let _ns = namespace_test_lock();
    let path = "\\??\\f1456_link";
    let first = NtObject::new_symbolic_link(9301, "\\Device\\HarddiskVolume1".into());
    let second = NtObject::new_symbolic_link(9302, "\\Device\\Other".into());
    let (published, first_state) = publish(path, first);
    let (reopened, second_state) = publish(path, second);
    assert_eq!(first_state, NamedObjectState::Created);
    assert_eq!(second_state, NamedObjectState::Existing);
    assert!(core::ptr::eq(published.as_ref(), reopened.as_ref()));
    assert_eq!(published.kind(), NtObjectType::SymbolicLink);
    assert_eq!(published.symbolic_link().unwrap().target(), "\\Device\\HarddiskVolume1");
    assert!(directory_entries(&lookup_directory("\\??").unwrap())
        .iter().any(|(name, kind)| name == "f1456_link" && kind == "SymbolicLink"));
}

#[test]
fn symbolic_link_walk_replaces_link_and_retains_suffix_case_insensitively() {
    let _ns = namespace_test_lock();
    let target = NtObject::new_symbolic_link(9401, "\\Device\\HarddiskVolume1".into());
    let (_link, state) = publish("\\??\\walk_link", target);
    assert_eq!(state, NamedObjectState::Created);
    assert_eq!(resolve_symbolic_links("\\??\\WALK_LINK\\Windows\\x").unwrap(),
        "\\Device\\HarddiskVolume1\\Windows\\x");
}

#[test]
fn symbolic_link_walk_bounds_cycles_and_long_chains() {
    let _ns = namespace_test_lock();
    let first = NtObject::new_symbolic_link(9402, "\\??\\walk_b".into());
    let second = NtObject::new_symbolic_link(9403, "\\??\\walk_a".into());
    let walk_a = publish("\\??\\walk_a", first); assert_eq!(walk_a.1, NamedObjectState::Created);
    let walk_b = publish("\\??\\walk_b", second); assert_eq!(walk_b.1, NamedObjectState::Created);
    // A cycle runs to the substitution bound, as any chain that long does.
    assert_eq!(resolve_symbolic_links("\\??\\walk_a\\leaf"), Err(SymbolicLinkResolutionError::Depth));

    let mut chain = alloc::vec::Vec::new();
    for index in 0..=MAX_SYMBOLIC_LINK_DEPTH {
        let name = alloc::format!("\\??\\walk_depth_{index}");
        let target = if index == MAX_SYMBOLIC_LINK_DEPTH {
            "\\Device\\depth_terminal".into()
        } else { alloc::format!("\\??\\walk_depth_{}", index + 1) };
        let published = publish(&name, NtObject::new_symbolic_link(9500 + index as u64, target));
        assert_eq!(published.1, NamedObjectState::Created); chain.push(published.0);
    }
    assert_eq!(resolve_symbolic_links("\\??\\walk_depth_0"), Err(SymbolicLinkResolutionError::Depth));
}

#[test]
fn symbolic_link_walk_does_not_follow_the_link_when_target_is_not_in_path() {
    let _ns = namespace_test_lock();
    let link = NtObject::new_symbolic_link(9404, "\\Device\\Target".into());
    let (_link, state) = publish("\\??\\walk_leaf", link); assert_eq!(state, NamedObjectState::Created);
    assert_eq!(resolve_symbolic_links("\\??\\walk_leaf").unwrap(), "\\Device\\Target");
}

#[test]
fn dos_devices_is_the_root_link_to_the_dos_device_directory() {
    let _ns = namespace_test_lock();
    assert!(lookup_directory(DOS_DEVICES_LINK).is_none());
    let link = lookup_object(DOS_DEVICES_LINK, NtObjectType::SymbolicLink).unwrap();
    assert_eq!(link.symbolic_link().unwrap().target(), DOS_DEVICES);
    assert_eq!(resolve_symbolic_links("\\DosDevices").unwrap(), "\\??");
    assert_eq!(resolve_symbolic_links("\\dosdevices\\C:").unwrap(), "\\??\\C:");
    let directory = lookup_directory(&resolve_symbolic_links("\\DosDevices").unwrap()).unwrap();
    assert_eq!(directory_path(&directory).as_deref(), Some(DOS_DEVICES));
    assert!(directory_entries(&lookup_directory("\\").unwrap())
        .iter().any(|(name, kind)| name == "DosDevices" && kind == "SymbolicLink"));
}

#[test]
fn parent_resolution_follows_linked_directories_but_not_the_leaf() {
    let _ns = namespace_test_lock();
    let leaf = NtObject::new_symbolic_link(9601, "\\Device\\Leaf".into());
    assert_eq!(publish("\\??\\parent_leaf", leaf).1, NamedObjectState::Created);
    assert_eq!(resolve_parent_symbolic_links("\\DosDevices\\parent_leaf").unwrap(), "\\??\\parent_leaf");
    assert_eq!(resolve_parent_symbolic_links("\\??\\parent_leaf").unwrap(), "\\??\\parent_leaf");
    assert_eq!(resolve_parent_symbolic_links("\\KnownDlls").unwrap(), "\\KnownDlls");
    assert_eq!(resolve_parent_symbolic_links("relative"), Err(SymbolicLinkResolutionError::InvalidPath));
}

#[test]
fn mount_manager_device_is_reached_through_its_dos_name() {
    let _ns = namespace_test_lock();
    let device = lookup_object(MOUNT_MANAGER_DEVICE, NtObjectType::Device).unwrap();
    assert_eq!(resolve_symbolic_links("\\??\\mountpointmanager").unwrap(), MOUNT_MANAGER_DEVICE);
    assert_eq!(resolve_symbolic_links("\\DosDevices\\MountPointManager").unwrap(), MOUNT_MANAGER_DEVICE);
    let reached = lookup_object(&resolve_symbolic_links(MOUNT_MANAGER_LINK).unwrap(), NtObjectType::Device).unwrap();
    assert!(Arc::ptr_eq(&device, &reached));
    assert!(directory_entries(&lookup_directory("\\Device").unwrap())
        .iter().any(|(name, kind)| name == "MountPointManager" && kind == "Device"));
    assert!(directory_entries(&lookup_directory(DOS_DEVICES).unwrap())
        .iter().any(|(name, kind)| name == "MountPointManager" && kind == "SymbolicLink"));
}

#[test]
fn console_dos_names_reach_the_console_device_names() {
    let _ns = namespace_test_lock();
    assert!(lookup_object(crate::nt_object::condrv::CONDRV_DEVICE, NtObjectType::Device).is_some());
    assert_eq!(resolve_symbolic_links("\\??\\CONIN$").unwrap(), "\\Device\\ConDrv\\CurrentIn");
    assert_eq!(resolve_symbolic_links("\\??\\conout$").unwrap(), "\\Device\\ConDrv\\CurrentOut");
    assert_eq!(resolve_symbolic_links("\\DosDevices\\CON").unwrap(), "\\Device\\ConDrv\\Console");
}

/// The prefix boot event (`31ab§3`): the first launcher creates it under the
/// seeded `\KernelObjects`, a concurrent one opens the same object, and the
/// name lives exactly as long as some process holds a handle (the service
/// manager inherits one), so the next launch after the last close creates it
/// afresh and runs setup again.
#[test]
fn boot_event_name_lives_as_long_as_a_handle_to_it() {
    let _ns = namespace_test_lock();
    let path = "\\KernelObjects\\__wineboot_event";
    let (event, state) = create_event(path, true, false);
    assert_eq!(state, NamedObjectState::Created, "the seeded directory admits the boot event");
    let launcher = super::super::NtHandleTable::new();
    let services = super::super::NtHandleTable::new();
    let held = launcher.insert(event.clone(), 0x001f_0003).unwrap();
    let (again, state) = create_event(path, true, false);
    assert_eq!(state, NamedObjectState::Existing);
    assert!(core::ptr::eq(event.as_ref(), again.as_ref()));
    let inherited = services.insert(again, 0x001f_0003).unwrap();
    assert!(launcher.close(held));
    assert!(lookup_object(path, NtObjectType::Event).is_some(), "the service manager's handle keeps the name");
    assert!(services.close(inherited));
    let first = Arc::downgrade(&event); drop(event);
    assert!(first.upgrade().is_none());
    assert!(lookup_object(path, NtObjectType::Event).is_none(), "the generation ended with the last reference");
    let (fresh, state) = create_event(path, true, false);
    assert_eq!(state, NamedObjectState::Created);
    assert!(first.upgrade().is_none() && fresh.handle_refs.load(core::sync::atomic::Ordering::Acquire) == 0);
    let table = super::super::NtHandleTable::new();
    assert!(table.close(table.insert(fresh, 0x001f_0003).unwrap()));
}

/// A driver host publishes a device interface link (`IoCreateSymbolicLink`:
/// created permanent, its handle closed at once). A session's open of the
/// interface path, in the lower case setupapi reports, still reaches the
/// device through the link.
#[test]
fn permanent_device_link_outlives_its_handle_and_reaches_the_device() {
    let _ns = namespace_test_lock();
    let device_path = "\\Device\\b3909_hid_pdo";
    let link_path = "\\??\\HID#VID_045E&PID_028E&XI_00#b3909#{6c53d5fd-6480-440f-b618-476750c5e1a6}";
    let table = super::super::NtHandleTable::new();
    let (device, state) = publish(device_path, NtObject::new(NtObjectType::Device, next_object_id()));
    assert_eq!(state, NamedObjectState::Created);
    make_permanent(&device);
    let (link, state) = publish(link_path, table.new_symbolic_link(device_path.into()));
    assert_eq!(state, NamedObjectState::Created);
    make_permanent(&link);
    let handle = table.insert(link, 0x000f_0001).unwrap();
    assert!(table.close(handle));
    let resolved = resolve_symbolic_links(&link_path.to_ascii_lowercase()).unwrap();
    let found = lookup_named(&resolved).unwrap();
    assert!(Arc::ptr_eq(&found, &device));
    assert!(lookup_named("\\??\\hid#vid_045e&pid_028e&xi_00#b3909_absent").is_none());
}

#[path = "sessions.rs"]
mod sessions;
#[path = "socket_device.rs"]
mod socket_device;

/// A name holds its parent directory: a temporary directory whose own last
/// outside reference is gone stays linked while a named child lives in it,
/// and goes with that child.
#[test]
fn a_named_child_pins_its_temporary_parent_directory() {
    let _ns = namespace_test_lock();
    let dir_path = "\\BaseNamedObjects\\b3922_private_dir";
    let child_path = "\\BaseNamedObjects\\b3922_private_dir\\child";
    let (dir, state) = publish(dir_path, NtObject::new(NtObjectType::Directory, 9901));
    assert_eq!(state, NamedObjectState::Created);
    let (child, state) = create_event(child_path, false, false);
    assert_eq!(state, NamedObjectState::Created);
    let weak_dir = Arc::downgrade(&dir); drop(dir);
    assert!(weak_dir.upgrade().is_some(), "the child's name holds the directory");
    assert!(lookup_directory(dir_path).is_some());
    assert!(lookup_object(child_path, NtObjectType::Event).is_some());
    assert_eq!(object_name(&child).as_deref(), Some(child_path));
    drop(child);
    assert!(weak_dir.upgrade().is_none(), "the last child going releases the directory");
    assert!(lookup_directory(dir_path).is_none());
}

/// Every directory lists only its children, the root included, with the
/// object type's own name.
#[test]
fn directory_listing_has_no_self_entry_and_names_every_type() {
    let _ns = namespace_test_lock();
    let root = lookup_directory("\\").unwrap();
    assert!(directory_entries(&root).iter().all(|(name, _)| !name.is_empty()));
    let (_keyed, _) = create_keyed_event("\\BaseNamedObjects\\b3922_keyed");
    assert!(directory_entries(&lookup_directory("\\BaseNamedObjects").unwrap())
        .iter().any(|(name, kind)| name == "b3922_keyed" && kind == "KeyedEvent"));
}

/// The boot namespace holds the null and socket devices, the mailslot
/// device's name directory, the DOS names `NUL` and `MAILSLOT` that reach
/// them, and one type object per type.
#[test]
fn boot_namespace_seeds_the_well_known_devices_and_type_objects() {
    let _ns = namespace_test_lock();
    let null = lookup_object(NULL_DEVICE, NtObjectType::Device).unwrap();
    assert_eq!(null.unix_device(), Some("/dev/null"));
    assert!(lookup_object(MAILSLOT_DEVICE, NtObjectType::Directory).is_some(), "the mailslot device holds the mailslot names");
    assert!(lookup_object(AFD_DEVICE, NtObjectType::Device).is_some());
    assert_eq!(resolve_symbolic_links("\\??\\NUL").unwrap(), NULL_DEVICE);
    assert_eq!(resolve_symbolic_links("\\??\\MAILSLOT\\box").unwrap(), "\\Device\\MailSlot\\box");
    let types = directory_entries(&lookup_directory(OBJECT_TYPES).unwrap());
    assert_eq!(types.len(), super::super::TYPE_NAMES.len());
    assert!(types.iter().all(|(_, kind)| kind == "Type"));
    assert!(types.iter().any(|(name, _)| name == "Event"));
}
