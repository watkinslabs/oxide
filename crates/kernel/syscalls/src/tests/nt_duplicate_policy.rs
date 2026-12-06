//! Duplication between two handle tables standing for two processes.

use super::*;
use sched::nt_object::{NtHandleTable, NtObjectType};
use crate::nt_access::{EVENT_ALL_ACCESS, EVENT_MODIFY_STATE, EVENT_QUERY_STATE, GENERIC_READ, GENERIC_WRITE, STANDARD_RIGHTS_READ,
    STANDARD_RIGHTS_WRITE, SYNCHRONIZE};

fn request(source: NtHandle, access: u32, attributes: u32, options: u32) -> Duplicate {
    Duplicate { source: source.raw(), access, attributes, options }
}

#[test]
fn inherit_attribute_and_same_attributes_choose_the_flags() {
    assert_eq!(duplicate_flags(OBJ_INHERIT, 0, 0), HANDLE_FLAG_INHERIT);
    assert_eq!(duplicate_flags(0, 0, HANDLE_FLAG_INHERIT), 0, "flags are not copied unless asked");
    assert_eq!(duplicate_flags(OBJ_INHERIT, DUPLICATE_SAME_ATTRIBUTES, 0x2), 0x2, "source flags replace the attribute");
    assert_eq!(duplicate_flags(0, DUPLICATE_SAME_ATTRIBUTES, 0x3), 0x3);
}

/// Pseudo-handles name the caller's own process, thread and tokens.
#[test]
fn pseudo_handles_name_the_callers_own_objects() {
    assert_eq!(source(0xffff_fffe), Source::CurrentThread);
    assert_eq!(source(0xffff_ffff), Source::CurrentProcess);
    assert_eq!(source(0x7fff_ffff), Source::CurrentProcess);
    assert_eq!(source(0xffff_fffc), Source::ProcessToken);
    assert_eq!(source(0xffff_fffb), Source::ThreadToken);
    assert_eq!(source(0xffff_fffa), Source::EffectiveToken);
    assert_eq!(source(0x24), Source::Table);
    assert!(is_current_process(u64::MAX) && is_current_process(0x7fff_ffff) && !is_current_process(0x24));
}

/// A handle goes from one process's table into another's.
#[test]
fn a_handle_duplicates_into_another_process() {
    let (parent, child) = (NtHandleTable::new(), NtHandleTable::new());
    let event = parent.insert(parent.new_event(true, false), EVENT_ALL_ACCESS).unwrap();
    let copy = duplicate(&parent, &child, None, request(event, 0, OBJ_INHERIT, DUPLICATE_SAME_ACCESS), &[]).unwrap();
    assert!(alloc::sync::Arc::ptr_eq(&parent.get(event, 0).unwrap(), &child.get(copy, 0).unwrap()));
    assert_eq!(child.access(copy), Some(EVENT_ALL_ACCESS));
    assert_eq!(child.flags(copy), Some(HANDLE_FLAG_INHERIT));
    assert!(parent.close(event) && child.close(copy));
}

/// Generic rights map through the type, `MAXIMUM_ALLOWED` is every right, and
/// a request wider than the source is granted when no descriptor refuses it.
#[test]
fn requested_rights_map_and_may_widen() {
    let table = NtHandleTable::new();
    let event = table.insert(table.new_event(true, false), SYNCHRONIZE).unwrap();
    let read = duplicate(&table, &table, None, request(event, GENERIC_READ, 0, 0), &[]).unwrap();
    assert_eq!(table.access(read), Some(STANDARD_RIGHTS_READ | EVENT_QUERY_STATE));
    let all = duplicate(&table, &table, None, request(event, crate::nt_access::MAXIMUM_ALLOWED, 0, 0), &[]).unwrap();
    assert_eq!(table.access(all), Some(EVENT_ALL_ACCESS));
    let write = duplicate(&table, &table, None, request(event, GENERIC_WRITE, 0, 0), &[]).unwrap();
    assert_eq!(table.access(write), Some(STANDARD_RIGHTS_WRITE | EVENT_MODIFY_STATE));
    for handle in [event, read, all, write] { assert!(table.close(handle)); }
}

/// A same-process duplicate that closes its source keeps the source's value
/// unless it widens the rights or the source is protected; the close then
/// does not happen. Any other close-source duplicate closes the source,
/// even a failed one.
#[test]
fn close_source_reuses_the_value_or_closes_whatever_happened() {
    let table = NtHandleTable::new();
    let event = table.insert(table.new_event(true, false), EVENT_ALL_ACCESS).unwrap();
    let reused = duplicate(&table, &table, None, request(event, SYNCHRONIZE, OBJ_INHERIT, DUPLICATE_CLOSE_SOURCE), &[]).unwrap();
    assert_eq!(reused, event);
    assert_eq!(table.access(reused), Some(SYNCHRONIZE));
    assert_eq!(table.flags(reused), Some(HANDLE_FLAG_INHERIT));
    assert!(!closes_source(DUPLICATE_CLOSE_SOURCE, true, event.raw(), Ok(reused)));
    let widened = duplicate(&table, &table, None, request(event, EVENT_ALL_ACCESS, 0, DUPLICATE_CLOSE_SOURCE), &[]).unwrap();
    assert_ne!(widened, event);
    assert!(closes_source(DUPLICATE_CLOSE_SOURCE, true, event.raw(), Ok(widened)));
    assert!(closes_source(DUPLICATE_CLOSE_SOURCE, false, event.raw(), Err(0xc000_0008)), "a failed duplicate still closes");
    assert!(!closes_source(0, false, event.raw(), Err(0xc000_0008)));
    let protected = table.insert(table.new_event(true, false), EVENT_ALL_ACCESS).unwrap();
    assert!(table.set_flags(protected, HANDLE_FLAG_PROTECT_FROM_CLOSE).is_some());
    let fresh = duplicate(&table, &table, None, request(protected, SYNCHRONIZE, 0, DUPLICATE_CLOSE_SOURCE), &[]).unwrap();
    assert_ne!(fresh, protected, "a protected source is never reused");
    assert!(table.close(event) && table.close(widened) && table.close(fresh));
}

/// A pseudo-handle source carries every right of its object.
#[test]
fn a_pseudo_source_carries_every_right_of_its_type() {
    let table = NtHandleTable::new();
    let own = table.new_object(NtObjectType::Process);
    let handle = duplicate(&table, &table, Some(own), Duplicate { source: CURRENT_PROCESS_HANDLE, access: 0, attributes: 0,
        options: DUPLICATE_SAME_ACCESS }, &[]).unwrap();
    assert_eq!(table.access(handle), Some(crate::nt_access::PROCESS_ALL_ACCESS));
    assert_eq!(duplicate(&table, &table, None, Duplicate { source: 0x4242, access: 0, attributes: 0, options: 0 }, &[]).err(),
        Some(0xc000_0008));
    assert!(table.close(handle));
}

/// A duplicate asking rights its source lacks is checked against the
/// object's descriptor for each checker token; one that asks nothing wider
/// is not checked.
#[test]
fn a_widened_duplicate_is_checked_against_the_descriptor() {
    use ntsec::{acl::{Ace, Acl}, descriptor::SE_DACL_PRESENT, sid, Descriptor, Subject};
    let table = NtHandleTable::new();
    let object = table.new_event(true, false);
    let sd = Descriptor { control: SE_DACL_PRESENT, owner: Some(sid::administrators()), group: Some(sid::administrators()), sacl: None,
        dacl: Some(Acl::new(alloc::vec![Ace::allow(0, SYNCHRONIZE, sid::everyone()), Ace::allow(0, EVENT_MODIFY_STATE, sid::local())])) };
    object.security().unwrap().store(&sd, ntsec::descriptor::OWNER_SECURITY_INFORMATION | ntsec::descriptor::GROUP_SECURITY_INFORMATION | ntsec::descriptor::DACL_SECURITY_INFORMATION, None);
    let sync = table.insert(object, SYNCHRONIZE).unwrap();
    let local = || Subject::from_unix(1000, 1000, &[]);
    let not_local = || { let mut subject = Subject::from_unix(1000, 1000, &[]); subject.groups.retain(|group| group.sid != sid::local()); subject };
    let granted = duplicate(&table, &table, None, request(sync, EVENT_MODIFY_STATE, 0, 0), &[&local]).unwrap();
    assert_eq!(table.access(granted), Some(EVENT_MODIFY_STATE));
    assert_eq!(duplicate(&table, &table, None, request(sync, EVENT_MODIFY_STATE, 0, 0), &[&local, &not_local]).err(), Some(0xc000_0022));
    assert!(duplicate(&table, &table, None, request(sync, SYNCHRONIZE, 0, 0), &[&not_local]).is_ok(), "nothing wider asked: not checked");
}
