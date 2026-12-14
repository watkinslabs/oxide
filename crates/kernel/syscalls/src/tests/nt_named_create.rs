// Named-create outcomes: a held name opens only under OBJ_OPENIF.

use super::*;
use ntsec::{acl::Ace, descriptor::SE_DACL_PRESENT, sid, Acl, Descriptor, Subject};

fn user(_: Acting) -> Subject { Subject::from_unix(1000, 1000, &[]) }
fn stranger(_: Acting) -> Subject { Subject::from_unix(2000, 2000, &[]) }
const SEC: Security<'static> = Security { sd: None, subject: &user };

#[test]
fn a_held_name_opens_only_a_same_typed_object_under_openif() {
    assert_eq!(named_create(NamedObjectState::Created, 0), (STATUS_SUCCESS, true));
    assert_eq!(named_create(NamedObjectState::Existing, OBJ_OPENIF), (STATUS_OBJECT_NAME_EXISTS, true));
    assert_eq!(named_create(NamedObjectState::Existing, 0), (STATUS_OBJECT_NAME_COLLISION, false));
    assert_eq!(named_create(NamedObjectState::TypeMismatch, OBJ_OPENIF), (STATUS_OBJECT_TYPE_MISMATCH, false));
    assert_eq!(named_create(NamedObjectState::TypeMismatch, 0), (STATUS_OBJECT_NAME_COLLISION, false));
    // A directory missing before the last element is an absent path; a
    // non-directory there cannot hold a name.
    assert_eq!(named_create(NamedObjectState::ParentMissing, OBJ_OPENIF), (STATUS_OBJECT_PATH_NOT_FOUND, false));
    assert_eq!(named_create(NamedObjectState::ParentNotDirectory, OBJ_OPENIF), (STATUS_OBJECT_TYPE_MISMATCH, false));
}

#[test]
fn attributes_are_optional_for_create_and_checked_in_order() {
    let named = Attributes { length: OBJECT_ATTRIBUTES_BYTES, name: Some((0x1000, 8)), ..Default::default() };
    assert_eq!(admit_attributes(None, false), Ok(()));
    assert_eq!(admit_attributes(None, true), Err(STATUS_INVALID_PARAMETER));
    assert_eq!(admit_attributes(Some(Attributes { length: 40, ..named }), false), Err(STATUS_INVALID_PARAMETER));
    assert_eq!(admit_attributes(Some(Attributes { name: Some((0x1001, 7)), ..named }), false), Err(STATUS_DATATYPE_MISALIGNMENT));
    assert_eq!(admit_attributes(Some(Attributes { name: Some((0x1000, 7)), ..named }), false), Err(STATUS_OBJECT_NAME_INVALID));
    assert_eq!(admit_attributes(Some(Attributes { name: None, root: 4, ..named }), false), Err(STATUS_OBJECT_NAME_INVALID));
    assert_eq!(admit_attributes(Some(named), true), Ok(()));
    assert!(names_object(Some(named)));
    assert!(!names_object(Some(Attributes { name: Some((0x1000, 0)), ..named })));
    assert!(!names_object(None));
    // CreateFileMappingW and CreateEventW pass a record with no name for an
    // unnamed object; it must create one, not be refused.
    assert!(!names_object(Some(Attributes { name: None, ..named })));
}

/// The prefix setup creates its boot event `OBJ_OPENIF | OBJ_INHERIT` so the
/// service manager it starts holds the name (`31ab§3`).
#[test]
fn obj_inherit_marks_the_created_handle_inheritable() {
    use crate::nt_duplicate_policy::HANDLE_FLAG_INHERIT;
    assert_eq!(handle_flags(OBJ_OPENIF | 0x2), HANDLE_FLAG_INHERIT);
    assert_eq!(handle_flags(0x2), HANDLE_FLAG_INHERIT);
    assert_eq!(handle_flags(OBJ_OPENIF), 0);
    assert_eq!(handle_flags(0), 0);
}

/// A driver's device link (`OBJ_CASE_INSENSITIVE | OBJ_OPENIF | OBJ_PERMANENT`,
/// its handle closed at once) keeps its name; reopening an existing link under
/// `OBJ_OPENIF` succeeds and changes no permanence; a held name without it
/// collides and returns no handle.
#[test]
fn symbolic_links_created_permanent_keep_their_name() {
    const OBJ_CASE_INSENSITIVE: u32 = 0x40;
    let device_link = OBJ_CASE_INSENSITIVE | OBJ_OPENIF | OBJ_PERMANENT;
    assert_eq!(symbolic_link_create(NamedObjectState::Created, device_link), (STATUS_SUCCESS, true, true));
    assert_eq!(symbolic_link_create(NamedObjectState::Created, OBJ_CASE_INSENSITIVE), (STATUS_SUCCESS, true, false));
    assert_eq!(symbolic_link_create(NamedObjectState::Existing, device_link), (STATUS_SUCCESS, true, false));
    assert_eq!(symbolic_link_create(NamedObjectState::Existing, OBJ_PERMANENT), (STATUS_OBJECT_NAME_COLLISION, false, false));
    assert_eq!(symbolic_link_create(NamedObjectState::TypeMismatch, device_link), (STATUS_OBJECT_TYPE_MISMATCH, false, false));
    assert_eq!(symbolic_link_create(NamedObjectState::ParentMissing, device_link), (STATUS_OBJECT_PATH_NOT_FOUND, false, false));
}

// Create and open over the shared namespace and a real handle table.

use sched::nt_object::{NtHandleTable, NtObjectType};
const STATUS_OBJECT_PATH_SYNTAX_BAD: u64 = crate::nt_directory_abi::STATUS_OBJECT_PATH_SYNTAX_BAD;
const STATUS_ACCESS_DENIED: u64 = 0xc000_0022;
const OBJ_INHERIT: u32 = 0x2;
const MUTANT_ALL_ACCESS: u32 = 0x001f_0001;

fn path(name: &str, attributes: u32) -> sched::nt_object::NsName {
    resolve_joined(Some(sched::nt_object::NsName::Absolute(sched::nt_object::BASE_NAMED_OBJECTS.into())), name, attributes).unwrap()
}

fn absolute(root: &str) -> Option<sched::nt_object::NsName> { Some(sched::nt_object::NsName::Absolute(root.into())) }

/// `CreateMutex("Global\\x")` twice: kernelbase passes `OBJ_OPENIF` and the
/// session directory as root. The second create returns a handle to the same
/// object with `STATUS_OBJECT_NAME_EXISTS` (`ERROR_ALREADY_EXISTS`); without
/// `OBJ_OPENIF` the held name is a collision that installs no handle.
#[test]
fn a_held_name_reopens_under_openif_and_otherwise_installs_nothing() {
    let table = NtHandleTable::new();
    let name = path("Global\\b3916_global_mutex", OBJ_OPENIF);
    assert_eq!(name.absolute(), Some("\\BaseNamedObjects\\b3916_global_mutex"));
    let (first, status) = create_in(&table, Some(&name), OBJ_OPENIF, table.new_mutant(None), MUTANT_ALL_ACCESS, named_create, &SEC).unwrap();
    assert_eq!(status, STATUS_SUCCESS);
    let again = path("Local\\b3916_global_mutex", OBJ_OPENIF);
    let (second, status) = create_in(&table, Some(&again), OBJ_OPENIF, table.new_mutant(None), MUTANT_ALL_ACCESS, named_create, &SEC).unwrap();
    assert_eq!(status, STATUS_OBJECT_NAME_EXISTS);
    assert!(alloc::sync::Arc::ptr_eq(&table.get(first, 0).unwrap(), &table.get(second, 0).unwrap()));
    let live = table.live_handle_count();
    assert_eq!(create_in(&table, Some(&name), 0, table.new_mutant(None), MUTANT_ALL_ACCESS, named_create, &SEC).err(), Some(STATUS_OBJECT_NAME_COLLISION));
    assert_eq!(create_in(&table, Some(&name), OBJ_OPENIF, table.new_event(true, false), 0x001f_0003, named_create, &SEC).err(), Some(STATUS_OBJECT_TYPE_MISMATCH));
    assert_eq!(table.live_handle_count(), live, "a refused create leaves no handle behind");
    assert!(table.close(first) && table.close(second));
    assert!(sched::nt_object::lookup_named(name.absolute().unwrap()).is_none(), "the last close drops a temporary name");
}

#[test]
fn an_unrooted_relative_name_is_a_syntax_error() {
    assert_eq!(resolve_joined(None, "b3916_x", OBJ_OPENIF).err(), Some(STATUS_OBJECT_PATH_SYNTAX_BAD));
    assert_eq!(resolve_joined(absolute("\\BaseNamedObjects"), "\\b3916_x", 0).err(), Some(STATUS_OBJECT_PATH_SYNTAX_BAD));
    assert_eq!(resolve_joined(absolute("\\BaseNamedObjects"), "a\\\\b", 0).err(), Some(STATUS_OBJECT_NAME_INVALID));
}

#[test]
fn a_trailing_separator_distinguishes_an_existing_object_from_a_missing_path() {
    assert_eq!(resolve_joined(None, "\\BaseNamedObjects\\", 0).err(), Some(STATUS_OBJECT_NAME_INVALID));
    assert_eq!(resolve_joined(None, "\\BaseNamedObjects\\b4263_missing\\", 0).err(), Some(STATUS_OBJECT_PATH_NOT_FOUND));
    assert_eq!(resolve_joined(absolute("\\BaseNamedObjects"), "b4263_missing\\", 0).err(), Some(STATUS_OBJECT_PATH_NOT_FOUND));
}

#[test]
fn a_root_name_is_not_trimmed_as_a_trailing_separator() {
    match resolve_joined(None, "\\", 0).unwrap() {
        sched::nt_object::NsName::Absolute(path) => assert_eq!(path, "\\"),
        sched::nt_object::NsName::Below(_, _) => panic!("root must resolve as an absolute namespace path"),
    }
}

/// Open statuses in order: absent name, absent directory, other type, no
/// right; `MAXIMUM_ALLOWED` grants every right of the type.
#[test]
fn open_reports_name_path_type_then_access() {
    let table = NtHandleTable::new();
    let name = path("b3916_open_event", 0);
    let (event, _) = create_in(&table, Some(&name), 0, table.new_event(true, false), 0x001f_0003, named_create, &SEC).unwrap();
    assert_eq!(open_in(&table, &path("b3916_absent", 0), 0, NtObjectType::Event, 0x0010_0000, &SEC).err(), Some(STATUS_OBJECT_NAME_NOT_FOUND));
    assert_eq!(open_in(&table, &path("b3916_absent_dir\\x", 0), 0, NtObjectType::Event, 0x0010_0000, &SEC).err(), Some(STATUS_OBJECT_PATH_NOT_FOUND));
    assert_eq!(open_in(&table, &name, 0, NtObjectType::Mutant, 0x0010_0000, &SEC).err(), Some(STATUS_OBJECT_TYPE_MISMATCH));
    assert_eq!(open_in(&table, &name, 0, NtObjectType::Event, 0, &SEC).err(), Some(STATUS_ACCESS_DENIED));
    let opened = open_in(&table, &name, 0, NtObjectType::Event, 0x0200_0000, &SEC).unwrap();
    assert_eq!(table.access(opened), Some(crate::nt_access::EVENT_ALL_ACCESS));
    let generic = open_in(&table, &name, 0, NtObjectType::Event, 0x4000_0000, &SEC).unwrap();
    assert_eq!(table.access(generic), Some(crate::nt_access::STANDARD_RIGHTS_WRITE | crate::nt_access::EVENT_MODIFY_STATE));
    for handle in [event, opened, generic] { assert!(table.close(handle)); }
}

/// `OBJ_INHERIT` makes the created or opened handle inheritable, whatever the
/// object type.
#[test]
fn obj_inherit_reaches_created_and_opened_handles_of_every_type() {
    let table = NtHandleTable::new();
    let name = path("b3916_inherit_mutex", 0);
    let (created, _) = create_in(&table, Some(&name), OBJ_INHERIT, table.new_mutant(None), MUTANT_ALL_ACCESS, named_create, &SEC).unwrap();
    let (unnamed, _) = create_in(&table, None, OBJ_INHERIT, table.new_semaphore(0, 1), 0x001f_0003, named_create, &SEC).unwrap();
    let opened = open_in(&table, &name, OBJ_INHERIT, NtObjectType::Mutant, MUTANT_ALL_ACCESS, &SEC).unwrap();
    let plain = open_in(&table, &name, 0, NtObjectType::Mutant, MUTANT_ALL_ACCESS, &SEC).unwrap();
    assert_eq!(table.flags(created), Some(crate::nt_duplicate_policy::HANDLE_FLAG_INHERIT));
    assert_eq!(table.flags(unnamed), Some(crate::nt_duplicate_policy::HANDLE_FLAG_INHERIT));
    assert_eq!(table.flags(opened), Some(crate::nt_duplicate_policy::HANDLE_FLAG_INHERIT));
    assert_eq!(table.flags(plain), Some(0));
    for handle in [created, unnamed, opened, plain] { assert!(table.close(handle)); }
}

/// `OBJ_PERMANENT` keeps a created name after its last handle closes.
#[test]
fn a_permanent_name_outlives_its_handles_and_a_temporary_one_does_not() {
    let table = NtHandleTable::new();
    let permanent = path("b3916_permanent", 0);
    let temporary = path("b3916_temporary", 0);
    let (a, _) = create_in(&table, Some(&permanent), OBJ_PERMANENT, table.new_event(true, false), 0x001f_0003, named_create, &SEC).unwrap();
    let (b, _) = create_in(&table, Some(&temporary), 0, table.new_event(true, false), 0x001f_0003, named_create, &SEC).unwrap();
    let object = table.get(a, 0).unwrap();
    assert!(table.close(a) && table.close(b));
    assert!(sched::nt_object::lookup_named(permanent.absolute().unwrap()).is_some());
    assert!(sched::nt_object::lookup_named(temporary.absolute().unwrap()).is_none());
    sched::nt_object::unlink(&object);
}

/// Names compare exactly unless `OBJ_CASE_INSENSITIVE` asks otherwise.
#[test]
fn case_sensitivity_follows_the_attributes() {
    let table = NtHandleTable::new();
    let name = path("B3916Exact", 0);
    let (event, _) = create_in(&table, Some(&name), 0, table.new_event(true, false), 0x001f_0003, named_create, &SEC).unwrap();
    let lower = path("b3916exact", 0);
    assert_eq!(open_in(&table, &lower, 0, NtObjectType::Event, 0x0010_0000, &SEC).err(), Some(STATUS_OBJECT_NAME_NOT_FOUND));
    let folded = open_in(&table, &lower, OBJ_CASE_INSENSITIVE, NtObjectType::Event, 0x0010_0000, &SEC).unwrap();
    assert!(table.close(event) && table.close(folded));
}

/// A create's descriptor is stored on the new object (defaults from the
/// creator's token) and every later open, and an `OBJ_OPENIF` create that
/// finds the object, is checked against it.
#[test]
fn a_created_descriptor_decides_later_opens() {
    let table = NtHandleTable::new();
    let name = path("b3923_secured_event", 0);
    let owner_only = Descriptor { control: SE_DACL_PRESENT, owner: None, group: None, sacl: None,
        dacl: Some(Acl::new(alloc::vec![Ace::allow(0, crate::nt_access::EVENT_ALL_ACCESS, sid::unix_id(1000))])) };
    let secured = Security { sd: Some(&owner_only), subject: &user };
    let (event, _) = create_in(&table, Some(&name), 0, table.new_event(true, false), 0x001f_0003, named_create, &secured).unwrap();
    let stored = table.get(event, 0).unwrap().security().unwrap().get().unwrap();
    assert_eq!(stored.owner, Some(user(Acting::Process).owner), "owner defaulted from the creator's token");
    let other = Security { sd: None, subject: &stranger };
    assert_eq!(open_in(&table, &name, 0, NtObjectType::Event, 0x0010_0000, &other).err(), Some(STATUS_ACCESS_DENIED));
    let again = path("b3923_secured_event", OBJ_OPENIF);
    assert_eq!(create_in(&table, Some(&again), OBJ_OPENIF, table.new_event(true, false), 0x0010_0000, named_create, &other).err(), Some(STATUS_ACCESS_DENIED));
    let mine = open_in(&table, &name, 0, NtObjectType::Event, 0x0200_0000, &SEC).unwrap();
    assert_eq!(table.access(mine), Some(crate::nt_access::EVENT_ALL_ACCESS));
    for handle in [event, mine] { assert!(table.close(handle)); }
}

/// A right the type names no use for is kept by a create, not refused.
#[test]
fn a_create_keeps_bits_the_type_does_not_name() {
    let table = NtHandleTable::new();
    let (event, _) = create_in(&table, None, 0, table.new_event(true, false), 0x0010_0800, named_create, &SEC).unwrap();
    assert_eq!(table.access(event), Some(0x0010_0800));
    assert!(table.close(event));
}

/// A directory object with no name is a root of its own: names below it
/// are found in it, not by a path (the object server looks a name up below
/// the root object); an absolute link target leaves it.
#[test]
fn an_unnamed_directory_roots_the_names_below_it() {
    use sched::nt_object::NsName;
    let table = NtHandleTable::new();
    let dir = table.new_object(NtObjectType::Directory);
    let below = |name: &str, attributes| resolve_joined(Some(NsName::Below(alloc::sync::Arc::clone(&dir), alloc::string::String::new())), name, attributes);
    let name = below("b3925_event", 0).unwrap();
    assert!(name.absolute().is_none(), "no path names it");
    let (created, status) = create_in(&table, Some(&name), 0, table.new_event(true, false), 0x001f_0003, named_create, &SEC).unwrap();
    assert_eq!(status, STATUS_SUCCESS);
    let opened = open_in(&table, &below("B3925_EVENT", OBJ_CASE_INSENSITIVE).unwrap(), OBJ_CASE_INSENSITIVE, NtObjectType::Event, 0x0010_0000, &SEC).unwrap();
    assert!(alloc::sync::Arc::ptr_eq(&table.get(created, 0).unwrap(), &table.get(opened, 0).unwrap()));
    assert_eq!(open_in(&table, &below("b3925_absent", 0).unwrap(), 0, NtObjectType::Event, 0x0010_0000, &SEC).err(), Some(STATUS_OBJECT_NAME_NOT_FOUND));
    assert_eq!(below("\\rooted", 0).err(), Some(STATUS_OBJECT_PATH_SYNTAX_BAD));
    let link = table.new_symbolic_link(alloc::string::String::from(sched::nt_object::BASE_NAMED_OBJECTS));
    create_in(&table, Some(&below("b3925_link", 0).unwrap()), 0, link, 0x000f_0001, named_create, &SEC).unwrap();
    assert_eq!(below("b3925_link\\x", 0).unwrap().absolute(), Some("\\BaseNamedObjects\\x"), "an absolute target leaves the directory");
}

/// Caller memory for the attribute reader: listed words, the rest faults.
struct Words(&'static [(u64, u64)]);
impl UserWords for Words {
    fn u32_at(&self, address: u64) -> Result<u32, ()> { self.u64_at(address).map(|word| word as u32) }
    fn u64_at(&self, address: u64) -> Result<u64, ()> { self.0.iter().find(|(at, _)| *at == address).map(|(_, word)| *word).ok_or(()) }
}

/// A record the caller cannot read, or whose name it cannot read, is an
/// access violation; a wrong length is refused before the name pointer is
/// touched, so a bad name under a bad length is still an invalid parameter.
#[test]
fn attribute_faults_are_access_violations_after_the_length_check() {
    const RECORD: [(u64, u64); 5] = [(0x1000, 48), (0x1008, 0), (0x1010, 0xdead_beef), (0x1018, 0x40), (0x1020, 0)];
    assert_eq!(read_attributes_from(&Words(&RECORD), 0), Ok(None));
    assert_eq!(read_attributes_from(&Words(&RECORD), 0x2000), Err(STATUS_ACCESS_VIOLATION));
    assert_eq!(read_attributes_from(&Words(&RECORD), 0x1000), Err(STATUS_ACCESS_VIOLATION));
    const SHORT: [(u64, u64); 5] = [(0x1000, 47), (0x1008, 0), (0x1010, 0xdead_beef), (0x1018, 0), (0x1020, 0)];
    let attrs = read_attributes_from(&Words(&SHORT), 0x1000).unwrap();
    assert_eq!(admit_attributes(attrs, false), Err(STATUS_INVALID_PARAMETER));
    const NAMED: [(u64, u64); 7] = [(0x1000, 48), (0x1008, 4), (0x1010, 0x3000), (0x1018, 0x40), (0x1020, 0), (0x3000, 0x000a_0008), (0x3008, 0x4000)];
    assert_eq!(read_attributes_from(&Words(&NAMED), 0x1000),
        Ok(Some(Attributes { length: 48, root: 4, attributes: 0x40, name: Some((0x4000, 8)), sd: 0 })));
}

/// A non-empty name needs a directory root (a link root is not followed);
/// an empty name opens the root itself when its type looks names up.
#[test]
fn a_root_admits_a_name_only_by_its_type() {
    assert_eq!(root_use(NtObjectType::Directory, false), Ok(RootUse::Below));
    assert_eq!(root_use(NtObjectType::SymbolicLink, false), Err(STATUS_OBJECT_TYPE_MISMATCH));
    assert_eq!(root_use(NtObjectType::Mutant, false), Err(STATUS_OBJECT_TYPE_MISMATCH));
    assert_eq!(root_use(NtObjectType::Directory, true), Ok(RootUse::Itself));
    assert_eq!(root_use(NtObjectType::SymbolicLink, true), Ok(RootUse::Itself));
    assert_eq!(root_use(NtObjectType::Section, true), Err(STATUS_OBJECT_TYPE_MISMATCH));
    assert_eq!(root_use(NtObjectType::Mutant, true), Err(STATUS_OBJECT_TYPE_MISMATCH));
}

/// A link target with no capacity is refused before its buffer; a null
/// buffer or a null attributes record is an access violation.
#[test]
fn a_link_target_is_checked_before_the_attributes() {
    assert_eq!(symbolic_link_target_admission(0, 0, 0), Err(STATUS_INVALID_PARAMETER));
    assert_eq!(symbolic_link_target_admission(24, 0, 0x1000), Err(STATUS_ACCESS_VIOLATION));
    assert_eq!(symbolic_link_target_admission(24, 0x2000, 0), Err(STATUS_ACCESS_VIOLATION));
    assert_eq!(symbolic_link_target_admission(24, 0x2000, 0x1000), Ok(()));
}
