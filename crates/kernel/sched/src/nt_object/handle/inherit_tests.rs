use super::*;

fn table_with(count: usize) -> (NtHandleTable, Vec<NtHandle>) {
    let table = NtHandleTable::new();
    let handles = (0..count).map(|_| table.insert(table.new_event(true, false), 3).unwrap()).collect();
    (table, handles)
}

#[test]
fn a_child_inherits_only_inheritable_handles_at_their_own_values() {
    let (parent, handles) = table_with(3);
    parent.set_flags(handles[0], HANDLE_FLAG_INHERIT).unwrap();
    parent.set_flags(handles[2], HANDLE_FLAG_INHERIT).unwrap();
    let child = NtHandleTable::new();
    child.inherit_from(&parent, None);
    assert!(Arc::ptr_eq(&child.get(handles[0], 0).unwrap(), &parent.get(handles[0], 0).unwrap()));
    assert!(child.get(handles[1], 0).is_none(), "a handle without the inherit flag stays behind");
    assert!(Arc::ptr_eq(&child.get(handles[2], 0).unwrap(), &parent.get(handles[2], 0).unwrap()));
    assert_eq!(child.access(handles[2]), Some(3));
    assert_eq!(child.flags(handles[2]), Some(HANDLE_FLAG_INHERIT));
}

#[test]
fn a_handle_list_limits_inheritance_to_the_named_inheritable_handles() {
    let (parent, handles) = table_with(3);
    for handle in &handles { parent.set_flags(*handle, HANDLE_FLAG_INHERIT).unwrap(); }
    parent.set_flags(handles[0], 0).unwrap();
    let child = NtHandleTable::new();
    child.inherit_from(&parent, Some(&[handles[0].raw(), handles[1].raw(), 0xdead_beef]));
    assert!(child.get(handles[0], 0).is_none(), "listing a handle does not make it inheritable");
    assert!(child.get(handles[1], 0).is_some());
    assert!(child.get(handles[2], 0).is_none(), "an unlisted handle stays behind");
}

#[test]
fn a_reused_slot_reaches_the_child_at_its_value() {
    let (parent, handles) = table_with(1);
    assert!(parent.close(handles[0]));
    let event = parent.new_event(true, false);
    let reused = parent.insert(Arc::clone(&event), 1).unwrap();
    assert_eq!(reused, handles[0], "the lowest free slot is reused at the same value");
    parent.set_flags(reused, HANDLE_FLAG_INHERIT).unwrap();
    let child = NtHandleTable::new();
    child.inherit_from(&parent, None);
    assert!(Arc::ptr_eq(&child.get(reused, 0).unwrap(), &event));
}

#[test]
fn an_adopted_seed_keeps_its_values_and_later_inserts_avoid_them() {
    let (parent, handles) = table_with(2);
    parent.set_flags(handles[1], HANDLE_FLAG_INHERIT).unwrap();
    let seed = NtHandleTable::new();
    seed.inherit_from(&parent, None);
    let console = seed.duplicate_from(&parent, handles[0].raw()).unwrap();
    let child = NtHandleTable::new();
    child.adopt(seed);
    assert!(Arc::ptr_eq(&child.get(handles[1], 0).unwrap(), &parent.get(handles[1], 0).unwrap()));
    assert!(Arc::ptr_eq(&child.get(console, 0).unwrap(), &parent.get(handles[0], 0).unwrap()));
    let fresh = child.insert(child.new_event(true, false), 1).unwrap();
    assert!(fresh != handles[1] && fresh != console);
}

#[test]
fn inheritance_and_adoption_account_named_handles_exactly_once() {
    let path = "\\BaseNamedObjects\\inherit_handle_lifetime";
    let (object, _) = namespace::create_event(path, false, false);
    let parent = NtHandleTable::new();
    let handle = parent.insert(object.clone(), 1).unwrap();
    parent.set_flags(handle, HANDLE_FLAG_INHERIT).unwrap();
    let seed = NtHandleTable::new();
    seed.inherit_from(&parent, None);
    assert_eq!(parent.handle_count(handle), Some(2));
    let child = NtHandleTable::new();
    child.adopt(seed);
    assert_eq!(parent.handle_count(handle), Some(2), "a move takes no new reference");
    drop(child);
    assert_eq!(parent.handle_count(handle), Some(1));
    drop(parent);
    drop(object);
    assert!(namespace::lookup_object(path, NtObjectType::Event).is_none());
}
