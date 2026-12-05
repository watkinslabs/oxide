//! Link keys and last-element creation (`31ac§3`): what a create makes, where
//! an open through a link reparses, and what a link key may hold.
use super::*;
use crate::{RegistryStore, Request, Response, Value};
use std::sync::atomic::{AtomicU32, Ordering};

static NEXT: AtomicU32 = AtomicU32::new(0);
const MAX: u32 = ntsec::access::MAXIMUM_ALLOWED;
const TARGET: &str = r"\Registry\Machine\System\ControlSet001";

fn store() -> (RegistryStore, std::path::PathBuf) {
    let path = std::env::temp_dir().join(format!("oxide-registry-walk-{}-{}.db", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed)));
    let _ = fs::remove_file(&path);
    (RegistryStore::open(&path, Hive::Machine).unwrap(), path)
}
fn create(subkey: &str, options: u32) -> Request { Request::Create { root: Root::LocalMachine, subkey: subkey.into(), options, access: MAX, security: None, class: Name::new() } }
fn open(subkey: &str, options: u32) -> Request { Request::Open { root: Root::LocalMachine, subkey: subkey.into(), access: MAX, options } }
fn handle(response: Response) -> KeyHandle {
    match response { Response::Handle { handle, .. } | Response::Created { handle, .. } => handle, other => panic!("expected a handle: {other:?}") }
}
fn link_value(target: &str) -> Value { Value { kind: ValueType(registry_wire::REG_LINK), data: target.encode_utf16().flat_map(u16::to_le_bytes).collect() } }
/// A new machine hive holds `System\CurrentControlSet` as a link to
/// `ControlSet001`; this opens the link itself and adds the target's keys.
fn make_link(store: &mut RegistryStore) -> KeyHandle {
    store.registry_mut().create_key(Root::LocalMachine, r"System\ControlSet001\Control").unwrap();
    handle(store.execute(open(r"System\CurrentControlSet", registry_wire::REG_OPTION_OPEN_LINK)))
}

#[test]
fn a_create_makes_only_the_last_element() {
    let (mut store, path) = store();
    handle(store.execute(create("System", 0)));
    assert_eq!(store.execute(create(r"System\Missing\Leaf", 0)), Response::Failure(Error::MissingKey), "a missing intermediate");
    assert!(store.registry().open_key(Root::LocalMachine, r"System\Missing").is_err(), "no intermediate was made");
    assert!(matches!(store.execute(create(r"System\Leaf", 0)), Response::Created { created: true, .. }));
    assert!(matches!(store.execute(create(r"System\\Leaf\\", 0)), Response::Created { created: false, .. }), "separator runs end an element");
    let _ = fs::remove_file(path);
}

#[test]
fn a_name_through_a_link_reparses_to_the_target_and_the_rest() {
    let (mut store, path) = store();
    let link = make_link(&mut store);
    assert_eq!(store.execute(open(r"System\CurrentControlSet\Control", 0)), Response::Reparse { target: TARGET.into(), rest: "Control".into() });
    assert_eq!(store.execute(open(r"System\CurrentControlSet", 0)), Response::Reparse { target: TARGET.into(), rest: Name::new() }, "a last-element link is followed");
    assert_eq!(store.execute(create(r"System\CurrentControlSet\New", 0)), Response::Reparse { target: TARGET.into(), rest: "New".into() });
    assert!(matches!(store.execute(open(r"System\CurrentControlSet", registry_wire::REG_OPTION_OPEN_LINK)), Response::Handle { .. }), "the link itself");
    assert_eq!(store.execute(Request::OpenRelative { key: link, subkey: "Control".into(), access: MAX, options: 0 }),
        Response::Reparse { target: TARGET.into(), rest: "Control".into() }, "a name below a link handle follows it");
    let _ = fs::remove_file(path);
}

#[test]
fn a_link_key_holds_only_its_link_value_and_a_link_create_collides() {
    let (mut store, path) = store();
    let link = make_link(&mut store);
    let refused = Value { kind: ValueType::String, data: vec![0, 0] };
    assert_eq!(store.execute(Request::Set { key: link, name: registry_wire::SYMBOLIC_LINK_VALUE.into(), value: refused }), Response::Failure(Error::AccessDenied), "wrong type");
    assert_eq!(store.execute(Request::Set { key: link, name: "Other".into(), value: link_value(TARGET) }), Response::Failure(Error::AccessDenied), "wrong name");
    assert_eq!(store.execute(create(r"System\CurrentControlSet", registry_wire::REG_OPTION_CREATE_LINK)), Response::Failure(Error::NameCollision));
    assert_eq!(store.execute(create(r"System\ControlSet001", registry_wire::REG_OPTION_CREATE_LINK)), Response::Failure(Error::NameCollision));
    let _ = fs::remove_file(path);
}

#[test]
fn a_link_without_an_absolute_target_names_nothing() {
    let (mut store, path) = store();
    let link = handle(store.execute(create("Dangling", registry_wire::REG_OPTION_CREATE_LINK)));
    assert!(matches!(store.execute(Request::Set { key: link, name: registry_wire::SYMBOLIC_LINK_VALUE.into(), value: link_value(TARGET) }), Response::Success), "a created link takes its value");
    store.execute(Request::DeleteValue { key: link, name: registry_wire::SYMBOLIC_LINK_VALUE.into() });
    assert_eq!(store.execute(open("Dangling", 0)), Response::Failure(Error::MissingKey), "no value");
    store.execute(Request::Set { key: link, name: registry_wire::SYMBOLIC_LINK_VALUE.into(), value: link_value("Relative") });
    assert_eq!(store.execute(open(r"Dangling\Below", 0)), Response::Failure(Error::MissingKey), "not absolute");
    let _ = fs::remove_file(path);
}

#[test]
fn a_link_survives_the_database_and_a_hive_transfer() {
    let (mut store, path) = store();
    make_link(&mut store);
    store.flush().unwrap();
    drop(store);
    let mut reopened = RegistryStore::open(&path, Hive::Machine).unwrap();
    assert_eq!(reopened.execute(open(r"System\CurrentControlSet", 0)), Response::Reparse { target: TARGET.into(), rest: Name::new() });
    let system = handle(reopened.execute(open("System", 0)));
    let Response::Bytes(hive) = reopened.execute(Request::SaveHive { key: system }) else { panic!("save") };
    let mut copy = Registry::new(Hive::Machine);
    copy.import_path(NameStr::new(r"HKLM\Copy"), &hive).unwrap();
    assert!(copy.keys.get(&canonical(NameStr::new(r"HKLM\Copy\CurrentControlSet"))).unwrap().link);
    let _ = fs::remove_file(path);
}
