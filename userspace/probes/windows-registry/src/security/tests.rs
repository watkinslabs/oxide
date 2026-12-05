//! Per-key security contracts (`31ac§3`): access checks, inheritance,
//! descriptor query/set and persistence of descriptors.
use super::*;
use crate::{RegistryStore, Request, Response, Value, ValueType};
use ntsec::{access::*, acl::*, sid};
use std::sync::atomic::{AtomicU32, Ordering};

static NEXT: AtomicU32 = AtomicU32::new(0);
fn scratch(label: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!("oxide-registry-security-{label}-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed)));
    let _ = fs::remove_dir_all(&path); fs::create_dir_all(&path).unwrap(); path
}
fn admin() -> Subject { Subject::from_unix(0, 0, &[]) }
fn user() -> Subject { Subject::from_unix(4242, 4242, &[]) }
fn dword(value: u32) -> Value { Value { kind: ValueType::Dword, data: value.to_le_bytes().to_vec() } }
fn create(root: Root, subkey: &str, access: u32, security: Option<Vec<u8>>) -> Request { Request::Create { root, subkey: subkey.into(), options: 0, access, security, class: Name::new() } }
fn handle(response: Response) -> (KeyHandle, u32) {
    match response { Response::Handle { handle, granted } | Response::Created { handle, granted, .. } => (handle, granted), other => panic!("expected handle: {other:?}") }
}
fn machine(label: &str) -> (RegistryStore, PathBuf) {
    let base = scratch(label);
    (RegistryStore::open(&base.join("machine.db"), Hive::Machine).unwrap(), base)
}

/// Machine hive defaults: Users read every key, only the administrator
/// creates or writes, and keys the administrator creates inherit the root's
/// ACEs.
#[test]
fn users_read_the_machine_hive_and_only_the_administrator_writes() {
    let (mut store, base) = machine("defaults");
    crate::tests::parents(&mut store, Root::LocalMachine, r"Software\Vendor");
    let (key, granted) = handle(store.execute_as(create(Root::LocalMachine, r"Software\Vendor", KEY_ALL_ACCESS, None), &admin()));
    assert_eq!(granted, KEY_ALL_ACCESS);
    assert_eq!(store.execute_as(Request::Set { key, name: "v".into(), value: dword(1) }, &admin()), Response::Success);
    let (read, granted) = handle(store.execute_as(Request::Open { root: Root::LocalMachine, subkey: r"Software\Vendor".into(), access: MAXIMUM_ALLOWED, options: 0 }, &user()));
    assert_eq!(granted, KEY_READ);
    assert_eq!(store.execute_as(Request::Query { key: read, name: "v".into() }, &user()), Response::Value(dword(1)));
    assert_eq!(store.execute_as(Request::Set { key: read, name: "v".into(), value: dword(2) }, &user()), Response::Failure(Error::AccessDenied));
    assert_eq!(store.execute_as(Request::Open { root: Root::LocalMachine, subkey: r"Software\Vendor".into(), access: KEY_SET_VALUE, options: 0 }, &user()), Response::Failure(Error::AccessDenied));
    crate::tests::parents(&mut store, Root::LocalMachine, r"Software\Vendor\Child");
    assert_eq!(store.execute_as(create(Root::LocalMachine, r"Software\Vendor\Child", KEY_READ, None), &user()), Response::Failure(Error::AccessDenied));
    // A create of an existing key is an open, checked the same way.
    crate::tests::parents(&mut store, Root::LocalMachine, r"Software\Vendor");
    assert_eq!(handle(store.execute_as(create(Root::LocalMachine, r"Software\Vendor", KEY_READ, None), &user())).1, KEY_READ);
    let sd = store.registry().security(r"HKLM\Software\Vendor").unwrap().clone();
    assert_eq!(sd.owner, Some(sid::administrators()));
    let aces = &sd.dacl.as_ref().unwrap().aces;
    assert!(aces.iter().all(|ace| ace.flags & INHERITED_ACE != 0));
    assert!(aces.contains(&Ace::allow(CONTAINER_INHERIT_ACE | INHERITED_ACE, KEY_READ, sid::users())));
    // CREATOR OWNER became the creator: the administrators group owns it.
    assert!(aces.contains(&Ace::allow(INHERITED_ACE, KEY_ALL_ACCESS, sid::administrators())));
    drop(store); let _ = fs::remove_dir_all(base);
}

/// An explicit descriptor that grants Users write lets a user create and
/// write below that key only; the new keys inherit it and the creator gets
/// the access it asked for.
#[test]
fn explicit_inheritable_grant_admits_user_creates_below_it_only() {
    let (mut store, base) = machine("explicit");
    let grant = Descriptor { control: SE_DACL_PRESENT | SE_DACL_PROTECTED, owner: Some(sid::administrators()), group: Some(sid::local_system()), sacl: None,
        dacl: Some(Acl::new(vec![Ace::allow(CONTAINER_INHERIT_ACE, KEY_ALL_ACCESS, sid::administrators()), Ace::allow(CONTAINER_INHERIT_ACE, KEY_READ | KEY_WRITE, sid::users())])) };
    crate::tests::parents(&mut store, Root::LocalMachine, r"Software\Shared");
    handle(store.execute_as(create(Root::LocalMachine, r"Software\Shared", KEY_ALL_ACCESS, Some(grant.encode().unwrap())), &admin()));
    crate::tests::parents(&mut store, Root::LocalMachine, r"Software\Shared\Device\Properties");
    let (key, granted) = handle(store.execute_as(create(Root::LocalMachine, r"Software\Shared\Device\Properties", KEY_READ | KEY_WRITE, None), &user()));
    assert_eq!(granted, KEY_READ | KEY_WRITE);
    assert_eq!(store.execute_as(Request::Set { key, name: "Name".into(), value: dword(7) }, &user()), Response::Success);
    let sd = store.registry().security(r"HKLM\Software\Shared\Device\Properties").unwrap();
    assert_eq!(sd.owner, Some(sid::unix_id(4242)));
    assert!(sd.dacl.as_ref().unwrap().aces.contains(&Ace::allow(CONTAINER_INHERIT_ACE | INHERITED_ACE, KEY_READ | KEY_WRITE, sid::users())));
    crate::tests::parents(&mut store, Root::LocalMachine, r"Software\Elsewhere");
    assert_eq!(store.execute_as(create(Root::LocalMachine, r"Software\Elsewhere", KEY_WRITE, None), &user()), Response::Failure(Error::AccessDenied));
    // A malformed explicit descriptor is refused before anything is created.
    crate::tests::parents(&mut store, Root::LocalMachine, r"Software\Bad");
    assert_eq!(store.execute_as(create(Root::LocalMachine, r"Software\Bad", KEY_READ, Some(vec![1, 0, 0, 0])), &admin()), Response::Failure(Error::InvalidSecurity));
    assert!(store.registry().open_key(Root::LocalMachine, r"Software\Bad").is_err());
    drop(store); let _ = fs::remove_dir_all(base);
}

/// Every operation through a handle needs its right in the open-time grant.
#[test]
fn handle_grant_bounds_each_operation() {
    let (mut store, base) = machine("grant");
    crate::tests::parents(&mut store, Root::LocalMachine, r"Software\Bounded\Child");
    handle(store.execute_as(create(Root::LocalMachine, r"Software\Bounded\Child", KEY_ALL_ACCESS, None), &admin()));
    let (query_only, granted) = handle(store.execute_as(Request::Open { root: Root::LocalMachine, subkey: r"Software\Bounded".into(), access: KEY_QUERY_VALUE, options: 0 }, &admin()));
    assert_eq!(granted, KEY_QUERY_VALUE);
    for request in [Request::Set { key: query_only, name: "v".into(), value: dword(1) }, Request::DeleteValue { key: query_only, name: "v".into() },
        Request::EnumKeys { key: query_only }, Request::DeleteKey { key: query_only }, Request::Rename { key: query_only, name: "x".into() },
        Request::Subscribe { key: query_only, filter: crate::REG_NOTIFY_CHANGE_LAST_SET, subtree: false }, Request::QuerySecurity { key: query_only, info: DACL_SECURITY_INFORMATION }] {
        assert_eq!(store.execute_as(request, &admin()), Response::Failure(Error::AccessDenied));
    }
    assert_eq!(store.execute_as(Request::Query { key: query_only, name: "absent".into() }, &admin()), Response::Failure(Error::MissingValue));
    // Hive save needs the backup privilege, whatever the handle grants.
    let (all, _) = handle(store.execute_as(Request::Open { root: Root::LocalMachine, subkey: r"Software\Bounded".into(), access: KEY_ALL_ACCESS, options: 0 }, &admin()));
    assert_eq!(store.execute_as(Request::SaveHive { key: all }, &user()), Response::Failure(Error::PrivilegeNotHeld));
    drop(store); let _ = fs::remove_dir_all(base);
}

/// Descriptor query and set through a handle: READ_CONTROL reads, WRITE_DAC
/// replaces the DACL and the new DACL decides later opens; a user may not
/// give a key away to another owner.
#[test]
fn query_and_set_security_drive_later_access_checks() {
    let base = scratch("set");
    let mut store = RegistryStore::open(&base.join("account.db"), Hive::Account).unwrap();
    let account = security::hive_owner(Some(Hive::Account));
    crate::tests::parents(&mut store, Root::CurrentUser, r"Software\Locked");
    let (key, _) = handle(store.execute_as(create(Root::CurrentUser, r"Software\Locked", KEY_ALL_ACCESS, None), &account));
    let bytes = match store.execute_as(Request::QuerySecurity { key, info: OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION }, &account) { Response::Bytes(bytes) => bytes, other => panic!("{other:?}") };
    let queried = Descriptor::decode(&bytes).unwrap();
    assert_eq!(queried.owner, Some(account.user.clone()));
    assert!(queried.group.is_none(), "only the requested parts");
    let deny = Descriptor { control: SE_DACL_PRESENT | SE_DACL_PROTECTED, owner: None, group: None, sacl: None,
        dacl: Some(Acl::new(vec![Ace::deny(0, KEY_QUERY_VALUE, sid::everyone()), Ace::allow(0, KEY_ALL_ACCESS, account.user.clone())])) };
    assert_eq!(store.execute_as(Request::SetSecurity { key, info: DACL_SECURITY_INFORMATION, descriptor: deny.encode().unwrap() }, &account), Response::Success);
    assert_eq!(store.execute_as(Request::Open { root: Root::CurrentUser, subkey: r"Software\Locked".into(), access: KEY_QUERY_VALUE, options: 0 }, &account), Response::Failure(Error::AccessDenied));
    assert_eq!(handle(store.execute_as(Request::Open { root: Root::CurrentUser, subkey: r"Software\Locked".into(), access: MAXIMUM_ALLOWED, options: 0 }, &account)).1, (KEY_ALL_ACCESS | SYNCHRONIZE) & !KEY_QUERY_VALUE);
    let give_away = Descriptor { control: 0, owner: Some(sid::administrators()), group: None, sacl: None, dacl: None };
    let (owner_handle, _) = handle(store.execute_as(Request::Open { root: Root::CurrentUser, subkey: r"Software\Locked".into(), access: WRITE_OWNER, options: 0 }, &account));
    // Only a subject that may restore (root running the suite) may assign another owner.
    let expected = if account.may_own(&sid::administrators()) { Response::Success } else { Response::Failure(Error::InvalidOwner) };
    assert_eq!(store.execute_as(Request::SetSecurity { key: owner_handle, info: OWNER_SECURITY_INFORMATION, descriptor: give_away.encode().unwrap() }, &account), expected);
    drop(store); let _ = fs::remove_dir_all(base);
}

/// Descriptors persist in format 2; a format-1 database is upgraded at open
/// with inherited descriptors and rewritten before it is served.
#[test]
fn descriptors_persist_and_format_one_is_upgraded_at_open() {
    let base = scratch("persist");
    let path = base.join("machine.db");
    let mut v1 = MAGIC_V1.to_vec();
    put_u32(&mut v1, 1); put_bytes(&mut v1, br"HKLM\Software\Old").unwrap(); put_u32(&mut v1, 1);
    put_bytes(&mut v1, b"v").unwrap(); put_u32(&mut v1, ValueType::Dword.raw()); put_bytes(&mut v1, &5u32.to_le_bytes()).unwrap();
    fs::write(&path, &v1).unwrap();
    let mut store = RegistryStore::open(&path, Hive::Machine).unwrap();
    assert!(!store.is_dirty());
    assert_eq!(&fs::read(&path).unwrap()[..MAGIC.len()], MAGIC.as_slice(), "the open rewrote the file in format 2");
    assert_eq!(store.registry().security(r"HKLM\Software\Old").unwrap().owner, Some(sid::administrators()));
    let grant = Descriptor { control: SE_DACL_PRESENT, owner: Some(sid::administrators()), group: Some(sid::local_system()), sacl: None,
        dacl: Some(Acl::new(vec![Ace::allow(CONTAINER_INHERIT_ACE, KEY_ALL_ACCESS, sid::users())])) };
    let (key, _) = handle(store.execute_as(Request::Open { root: Root::LocalMachine, subkey: r"Software\Old".into(), access: WRITE_DAC, options: 0 }, &admin()));
    assert_eq!(store.execute_as(Request::SetSecurity { key, info: DACL_SECURITY_INFORMATION, descriptor: grant.encode().unwrap() }, &admin()), Response::Success);
    store.flush().unwrap(); drop(store);
    let mut reopened = RegistryStore::open(&path, Hive::Machine).unwrap();
    assert_eq!(reopened.registry().security(r"HKLM\Software\Old").unwrap().dacl, grant.dacl);
    let (key, granted) = handle(reopened.execute_as(Request::Open { root: Root::LocalMachine, subkey: r"Software\Old".into(), access: MAXIMUM_ALLOWED, options: 0 }, &user()));
    assert_eq!(granted, KEY_ALL_ACCESS);
    assert_eq!(reopened.execute_as(Request::Query { key, name: "v".into() }, &user()), Response::Value(dword(5)));
    drop(reopened); let _ = fs::remove_dir_all(base);
}

/// An account database copied from the Default user hive is re-secured for
/// the account: root owned by it, every key inheriting from that root.
#[test]
fn default_hive_copy_is_resecured_for_the_new_account() {
    let base = scratch("default");
    let setup = Subject::from_unix(0, 0, &[]);
    let mut template = Registry::new(Hive::Account);
    template.keys.get_mut(&canonical(NameStr::new("HKCU"))).unwrap().security = account_root(&setup);
    template.create_key(Root::CurrentUser, r"Control Panel\Desktop").unwrap();
    template.reassign_account(&setup).unwrap();
    assert_eq!(template.security(r"HKCU\Control Panel\Desktop").unwrap().owner, Some(sid::administrators()));
    template.save(&base.join("default.hive")).unwrap();
    let store = RegistryStore::open_account_exclusive(&base.join("account.db"), &base.join("default.hive")).unwrap();
    let account = security::hive_owner(Some(Hive::Account));
    assert_eq!(store.registry().security("HKCU").unwrap(), &account_root(&account));
    let desktop = store.registry().security(r"HKCU\Control Panel\Desktop").unwrap();
    assert_eq!(desktop.owner, Some(account.owner.clone()));
    assert!(desktop.dacl.as_ref().unwrap().aces.contains(&Ace::allow(CONTAINER_INHERIT_ACE | INHERITED_ACE, KEY_ALL_ACCESS, account.user.clone())));
    drop(store); let _ = fs::remove_dir_all(base);
}

/// Format-2 (no class text or write time), format-3 (no flags) and format-4
/// (UTF-8 names) and format-5 (legacy SIDs) databases load and are
/// upgraded; a format-6 one loads without a rewrite.
#[test]
fn older_databases_are_upgraded_and_format_six_is_current() {
    let base = scratch("seed");
    let path = base.join("seed.db");
    fs::write(&path, b"OXREG\0\x02\0\0\0\0\0").unwrap();
    let (registry, rewrite) = Registry::load(&path, Hive::Account).unwrap();
    assert!(rewrite);
    assert_eq!(registry.keys.len(), 1);
    fs::write(&path, b"OXREG\0\x03\0\0\0\0\0").unwrap();
    let (registry, rewrite) = Registry::load(&path, Hive::Account).unwrap();
    assert!(rewrite);
    assert_eq!(registry.keys.len(), 1);
    fs::write(&path, b"OXREG\0\x04\0\0\0\0\0").unwrap();
    let (registry, rewrite) = Registry::load(&path, Hive::Account).unwrap();
    assert!(rewrite);
    assert_eq!(registry.keys.len(), 1);
    fs::write(&path, b"OXREG\0\x05\0\0\0\0\0").unwrap();
    let (registry, rewrite) = Registry::load(&path, Hive::Account).unwrap();
    assert!(rewrite);
    assert_eq!(registry.keys.len(), 1);
    fs::write(&path, b"OXREG\0\x06\0\0\0\0\0").unwrap();
    let (registry, rewrite) = Registry::load(&path, Hive::Account).unwrap();
    assert!(!rewrite);
    assert_eq!(registry.keys.len(), 1);
    let _ = fs::remove_dir_all(base);
}

/// An open asking no right is refused, as every object open is; asking
/// the maximum allowed opens with what the descriptor grants (the
/// enumeration's per-subkey facts read relies on it).
#[test]
fn an_open_asking_nothing_is_refused_and_the_maximum_is_granted() {
    let (mut store, base) = machine("nothing");
    crate::tests::parents(&mut store, Root::LocalMachine, r"Software\Quiet");
    let _ = handle(store.execute_as(create(Root::LocalMachine, r"Software\Quiet", KEY_ALL_ACCESS, None), &admin()));
    assert_eq!(store.execute_as(Request::Open { root: Root::LocalMachine, subkey: r"Software\Quiet".into(), access: 0, options: 0 }, &user()), Response::Failure(Error::AccessDenied));
    assert_eq!(handle(store.execute_as(Request::Open { root: Root::LocalMachine, subkey: r"Software\Quiet".into(), access: MAXIMUM_ALLOWED, options: 0 }, &user())).1, KEY_READ);
    drop(store); let _ = fs::remove_dir_all(base);
}

/// A request carries the caller's token: the connection's identity bounds
/// which tokens it may assert, and the asserted one decides the access.
#[test]
fn a_request_runs_with_the_token_it_carries_within_the_connection_bound() {
    let (mut store, base) = machine("asserted");
    crate::tests::parents(&mut store, Root::LocalMachine, r"Software\Vendor");
    handle(store.execute_as(create(Root::LocalMachine, r"Software\Vendor", KEY_ALL_ACCESS, None), &admin()));
    let as_user = |request| Request::As { subject: user(), request: Box::new(request) };
    let open = |access| Request::Open { root: Root::LocalMachine, subkey: r"Software\Vendor".into(), access, options: 0 };
    assert_eq!(store.execute_as(as_user(open(KEY_SET_VALUE)), &admin()), Response::Failure(Error::AccessDenied), "an administrator connection acting for a user");
    assert_eq!(handle(store.execute_as(as_user(open(MAXIMUM_ALLOWED)), &admin())).1, KEY_READ);
    let as_admin = Request::As { subject: admin(), request: Box::new(open(KEY_SET_VALUE)) };
    assert_eq!(store.execute_as(as_admin, &user()), Response::Failure(Error::AccessDenied), "a user connection cannot assert an administrator");
    let mut reduced = user(); reduced.privileges.clear();
    assert!(matches!(store.execute_as(Request::As { subject: reduced, request: Box::new(open(KEY_READ)) }, &user()), Response::Handle { .. }), "its own reduced token");
    let _ = fs::remove_dir_all(base);
}
