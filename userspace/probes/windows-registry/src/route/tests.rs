//! Machine-hive routing, authority and Default-hive contracts (`31ac§3`).
use super::*;
use crate::NameStr;
use crate::{Hive, Name, RegistryStore, Role, ServerLimits, Value, ValueType, Registry, REG_NOTIFY_CHANGE_LAST_SET, serve_listener, peer_subject, Peers};
use std::{fs, num::NonZeroUsize, os::unix::net::{UnixListener, UnixStream}, path::PathBuf, sync::atomic::{AtomicU32, Ordering}, thread, time::{Duration, Instant}};

static NEXT: AtomicU32 = AtomicU32::new(0);
const LIMITS: ServerLimits = ServerLimits { max_clients: NonZeroUsize::new(8).unwrap() };

fn dir(label: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!("oxide-registry-route-{label}-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed)));
    let _ = fs::remove_dir_all(&path); fs::create_dir_all(&path).unwrap(); path
}
fn uid() -> u32 {
    // SAFETY: getuid takes no arguments, cannot fail and touches no memory of this test.
    unsafe { libc::getuid() }
}

/// System service plus one account service; returns the account endpoint.
struct Services { base: PathBuf, account: PathBuf, machine: PathBuf }
impl Services {
    /// `administrator`: whether machine callers act as an administrator or a
    /// standard account, whatever groups the test runner holds.
    fn start(label: &str, administrator: bool) -> Self {
        let base = dir(label);
        let machine = base.join("machine.sock"); let account = base.join("account.sock");
        let mut store = RegistryStore::open_exclusive(&base.join("machine.db"), Hive::Machine).unwrap();
        // Machine setup's upper keys: a create makes only a name's last element.
        store.registry_mut().create_key(Root::LocalMachine, r"Software\Classes").unwrap();
        let listener = UnixListener::bind(&machine).unwrap();
        thread::spawn(move || serve_listener(listener, store, LIMITS, Role::Machine { peers: Peers::As(if administrator { ntsec::Subject::from_unix(0, 0, &[]) } else { ntsec::Subject::from_unix(uid(), uid(), &[]) }) }));
        let mut store = RegistryStore::open_account_exclusive(&base.join("account.db"), &base.join("default-user.hive")).unwrap();
        store.registry_mut().create_key(Root::CurrentUser, r"Software\Classes").unwrap();
        let listener = UnixListener::bind(&account).unwrap();
        let route = Role::Account { machine: machine.clone() };
        thread::spawn(move || serve_listener(listener, store, LIMITS, route));
        Self { base, account, machine }
    }
    fn client(&self) -> Client { Client::connect(&self.account).unwrap() }
    fn machine_client(&self) -> Client { Client::connect(&self.machine).unwrap() }
}
impl Drop for Services { fn drop(&mut self) { let _ = fs::remove_dir_all(&self.base); } }

fn handle(response: Response) -> KeyHandle { match response { Response::Handle { handle: key, .. } | Response::Created { handle: key, .. } => key, other => panic!("expected handle: {other:?}") } }
fn dword(value: u32) -> Value { Value { kind: ValueType::Dword, data: value.to_le_bytes().to_vec() } }

#[test]
fn requests_route_by_root_handle_and_watch_and_tags_round_trip() {
    let machine = |target| matches!(target, Target::Machine(_));
    let enclosed = |request| Request::As { subject: ntsec::Subject::from_unix(1000, 1000, &[]), request: Box::new(request) };
    assert!(matches!(classify(enclosed(Request::Open { root: Root::LocalMachine, subkey: "x".into(), access: 0, options: 0 })), Target::Machine(Request::As { .. })), "the token travels to the machine service");
    assert!(matches!(classify(enclosed(Request::Close { key: KeyHandle(5) })), Target::Account(Request::As { .. })));
    for root in [Root::LocalMachine, Root::Classes] { assert!(machine(classify(Request::Open { root, subkey: "x".into(), access: ntsec::access::MAXIMUM_ALLOWED, options: 0 }))); }
    assert!(!machine(classify(Request::Create { root: Root::CurrentUser, subkey: "x".into(), options: 0, access: ntsec::access::MAXIMUM_ALLOWED, security: None, class: Name::new() })));
    let tagged = KeyHandle(0x1234 | MACHINE_TAG);
    match classify(Request::Set { key: tagged, name: "v".into(), value: dword(1) }) { Target::Machine(Request::Set { key, .. }) => assert_eq!(key, KeyHandle(0x1234)), other => panic!("{other:?}") }
    match classify(Request::Close { key: KeyHandle(0x1234) }) { Target::Account(Request::Close { key }) => assert_eq!(key, KeyHandle(0x1234)), other => panic!("{other:?}") }
    for raw in [HKEY_LOCAL_MACHINE, HKEY_CLASSES_ROOT] { assert!(machine(classify(Request::EnumKeys { key: KeyHandle(raw) }))); }
    assert!(!machine(classify(Request::EnumKeys { key: KeyHandle(crate::HKEY_CURRENT_USER) })));
    match classify(Request::Unsubscribe { subscription: 7 | MACHINE_TAG }) { Target::Machine(Request::Unsubscribe { subscription }) => assert_eq!(subscription, 7), other => panic!("{other:?}") }
    assert!(!machine(classify(Request::Unsubscribe { subscription: 7 })));
    assert_eq!(tag(Response::Handle { handle: KeyHandle(0x1000), granted: 1 }), Response::Handle { handle: KeyHandle(0x1000 | MACHINE_TAG), granted: 1 });
    assert_eq!(tag(Response::Subscription(3)), Response::Subscription(3 | MACHINE_TAG));
    assert_eq!(tag(Response::Success), Response::Success);
}

#[test]
fn machine_requests_round_trip_through_the_account_service() {
    let services = Services::start("trip", true);
    let mut client = services.client();
    let key = handle(client.execute(Request::Create { root: Root::LocalMachine, subkey: r"Software\Oxide".into(), options: 0, access: ntsec::access::MAXIMUM_ALLOWED, security: None, class: Name::new() }).unwrap());
    assert_ne!(key.raw() & MACHINE_TAG, 0, "machine handle carries the hive tag");
    let mut stream = crate::notifier::open_stream(&mut client, &services.account).unwrap();
    let watch = match client.execute(Request::Subscribe { key, filter: REG_NOTIFY_CHANGE_LAST_SET, subtree: false }).unwrap() { Response::Subscription(id) => id, other => panic!("{other:?}") };
    assert_ne!(watch & MACHINE_TAG, 0);
    // A writer that is no NT process, straight to the system service.
    let mut writer = services.machine_client();
    let direct = handle(writer.execute(Request::Open { root: Root::LocalMachine, subkey: r"Software\Oxide".into(), access: ntsec::access::MAXIMUM_ALLOWED, options: 0 }).unwrap());
    assert_eq!(writer.execute(Request::Set { key: direct, name: "Build".into(), value: dword(7) }).unwrap(), Response::Success);
    stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut fired = [0u8; 8];
    std::io::Read::read_exact(&mut stream, &mut fired).expect("the relayed notification arrives without another request");
    assert_eq!(u64::from_le_bytes(fired), watch);
    assert_eq!(client.execute(Request::Query { key, name: "build".into() }).unwrap(), Response::Value(dword(7)));
    let child = handle(client.execute(Request::CreateRelative { key, subkey: "Child".into(), options: 0, access: ntsec::access::MAXIMUM_ALLOWED, security: None, class: Name::new() }).unwrap());
    assert_eq!(client.execute(Request::EnumKeys { key }).unwrap(), Response::Keys(vec!["Child".into()]));
    assert_eq!(client.execute(Request::EnumValues { key }).unwrap(), Response::Values(vec![("Build".into(), dword(7))]));
    assert_eq!(client.execute(Request::QueryPath { key: child }).unwrap(), Response::Text(r"HKLM\Software\Oxide\Child".into()));
    assert_eq!(client.execute(Request::DeleteKey { key: child }).unwrap(), Response::Success);
    assert_eq!(client.execute(Request::Close { key: child }).unwrap(), Response::Success);
    assert_eq!(client.execute(Request::DeleteValue { key, name: "Build".into() }).unwrap(), Response::Success);
    assert_eq!(client.execute(Request::Flush { key }).unwrap(), Response::Success);
    // HKCU stays in the account service, untagged.
    let user = handle(client.execute(Request::Create { root: Root::CurrentUser, subkey: r"Software\Oxide".into(), options: 0, access: ntsec::access::MAXIMUM_ALLOWED, security: None, class: Name::new() }).unwrap());
    assert_eq!(user.raw() & MACHINE_TAG, 0);
    assert_eq!(client.execute(Request::Set { key: user, name: "Theme".into(), value: dword(1) }).unwrap(), Response::Success);
    assert_eq!(client.execute(Request::Set { key, name: "Machine".into(), value: dword(2) }).unwrap(), Response::Success);
    assert_eq!(client.execute(Request::Flush { key: user }).unwrap(), Response::Success);
    assert_eq!(client.execute(Request::Flush { key }).unwrap(), Response::Success);
    // One owner per root: the machine value lives only in machine.db.
    let (account, _) = Registry::load(&services.base.join("account.db"), Hive::Account).unwrap();
    assert!(account.open_key(Root::CurrentUser, r"Software\Oxide").is_ok());
    assert!(!String::from_utf8_lossy(&fs::read(services.base.join("account.db")).unwrap()).contains("HKLM"), "no machine key in an account database");
    let (machine, _) = Registry::load(&services.base.join("machine.db"), Hive::Machine).unwrap();
    let path = machine.open_key(Root::LocalMachine, r"Software\Oxide").unwrap();
    assert_eq!(machine.query_value(&path, "Machine"), Ok(dword(2)));
    assert!(machine.open_key(Root::CurrentUser, r"Software\Oxide").is_err());
}

#[test]
fn non_administrator_reads_the_machine_hive_and_is_denied_writes() {
    let services = Services::start("deny", false);
    let mut client = services.client();
    assert_eq!(client.execute(Request::Create { root: Root::LocalMachine, subkey: r"Software\Missing".into(), options: 0, access: ntsec::access::MAXIMUM_ALLOWED, security: None, class: Name::new() }).unwrap(), Response::Failure(Error::AccessDenied));
    // A create of an existing key opens it.
    let classes = handle(client.execute(Request::Create { root: Root::Classes, subkey: Name::new(), options: 0, access: ntsec::access::MAXIMUM_ALLOWED, security: None, class: Name::new() }).unwrap());
    assert_eq!(client.execute(Request::QueryPath { key: classes }).unwrap(), Response::Text(r"HKLM\Software\Classes".into()));
    let software = handle(client.execute(Request::Open { root: Root::LocalMachine, subkey: "Software".into(), access: ntsec::access::MAXIMUM_ALLOWED, options: 0 }).unwrap());
    assert_eq!(client.execute(Request::EnumKeys { key: software }).unwrap(), Response::Keys(vec!["Classes".into()]));
    let reopened = handle(client.execute(Request::CreateRelative { key: software, subkey: "classes".into(), options: 0, access: ntsec::access::MAXIMUM_ALLOWED, security: None, class: Name::new() }).unwrap());
    assert_eq!(client.execute(Request::QueryPath { key: reopened }).unwrap(), Response::Text(r"HKLM\Software\Classes".into()));
    for request in [
        Request::Set { key: software, name: "v".into(), value: dword(1) },
        Request::DeleteValue { key: software, name: "v".into() },
        Request::DeleteKey { key: classes },
        Request::Rename { key: classes, name: "Other".into() },
        Request::CreateRelative { key: software, subkey: "New".into(), options: 0, access: ntsec::access::MAXIMUM_ALLOWED, security: None, class: Name::new() },
    ] { assert_eq!(client.execute(request).unwrap(), Response::Failure(Error::AccessDenied)); }
    // Loading a hive needs the restore privilege, not a key right.
    assert_eq!(client.execute(Request::LoadHive { root: Root::LocalMachine, subkey: "Loaded".into(), bytes: Vec::new() }).unwrap(), Response::Failure(Error::PrivilegeNotHeld));
    // Handle validation precedes the authority check.
    assert_eq!(client.execute(Request::Set { key: KeyHandle(0x7777 | MACHINE_TAG), name: "v".into(), value: dword(1) }).unwrap(), Response::Failure(Error::MissingKey));
    // The reader's own hive stays writable.
    let user = handle(client.execute(Request::Create { root: Root::CurrentUser, subkey: "Software".into(), options: 0, access: ntsec::access::MAXIMUM_ALLOWED, security: None, class: Name::new() }).unwrap());
    assert_eq!(client.execute(Request::Set { key: user, name: "v".into(), value: dword(1) }).unwrap(), Response::Success);
}

#[test]
fn peer_identity_is_the_connecting_credentials() {
    let (left, _right) = UnixStream::pair().unwrap();
    let administrators = ntsec::sid::administrators();
    let subject = peer_subject(&left).unwrap();
    assert_eq!(subject.user, ntsec::sid::unix_id(uid()));
    // SAFETY: getgid takes no arguments, cannot fail and touches no memory of this test.
    let gid = unsafe { libc::getgid() };
    let mut groups = vec![0 as libc::gid_t; 256];
    // SAFETY: getgroups writes at most the given count of gids into the test-owned vector.
    let count = unsafe { libc::getgroups(groups.len() as i32, groups.as_mut_ptr()) };
    groups.truncate(count.max(0) as usize);
    assert_eq!(subject, ntsec::Subject::from_unix(uid(), gid, &groups), "the peer's own credentials, supplementary groups included");
    let _ = administrators;
}

#[test]
fn classes_root_is_the_machine_software_classes_key() {
    let services = Services::start("classes", true);
    let mut client = services.client();
    let progid = handle(client.execute(Request::Create { root: Root::Classes, subkey: ".oxide".into(), options: 0, access: ntsec::access::MAXIMUM_ALLOWED, security: None, class: Name::new() }).unwrap());
    assert_eq!(client.execute(Request::Set { key: progid, name: Name::new(), value: dword(3) }).unwrap(), Response::Success);
    let machine = handle(client.execute(Request::Open { root: Root::LocalMachine, subkey: r"software\classes\.OXIDE".into(), access: ntsec::access::MAXIMUM_ALLOWED, options: 0 }).unwrap());
    assert_eq!(client.execute(Request::Query { key: machine, name: Name::new() }).unwrap(), Response::Value(dword(3)));
    // HKCU classes are the user's own key, not merged into the classes root.
    let user = handle(client.execute(Request::Create { root: Root::CurrentUser, subkey: r"Software\Classes\.useronly".into(), options: 0, access: ntsec::access::MAXIMUM_ALLOWED, security: None, class: Name::new() }).unwrap());
    assert_eq!(client.execute(Request::Close { key: user }).unwrap(), Response::Success);
    assert_eq!(client.execute(Request::Open { root: Root::Classes, subkey: ".useronly".into(), access: ntsec::access::MAXIMUM_ALLOWED, options: 0 }).unwrap(), Response::Failure(Error::MissingKey));
    assert_eq!(client.execute(Request::EnumKeys { key: KeyHandle(HKEY_CLASSES_ROOT) }).unwrap(), Response::Keys(vec![".oxide".into()]));
}

#[test]
fn account_database_is_created_from_the_default_user_hive_once() {
    let base = dir("default");
    // A template carrying a machine record copies none of it.
    let mut mixed = Registry::snapshot(); let stray = mixed.create_key(Root::LocalMachine, "Software\\Stray").unwrap(); mixed.set_value(&stray, "x", dword(1)).unwrap();
    let user = mixed.create_key(Root::CurrentUser, r"Control Panel\Desktop").unwrap(); mixed.set_value(&user, "Wallpaper", dword(9)).unwrap();
    mixed.save(&base.join("default-user.hive")).unwrap();
    let store = RegistryStore::open_account_exclusive(&base.join("account.db"), &base.join("default-user.hive")).unwrap();
    let path = store.registry().open_key(Root::CurrentUser, r"control panel\desktop").unwrap();
    assert_eq!(store.registry().query_value(&path, "wallpaper"), Ok(dword(9)));
    drop(store);
    let (copied, _) = Registry::load(&base.join("account.db"), Hive::Account).unwrap();
    assert!(copied.keys.keys().all(|key| key.starts_with(&crate::registry::canonical(NameStr::new("HKCU")))), "no machine key copied: {:?}", copied.keys.keys().collect::<Vec<_>>());
    // An existing account database is never re-copied.
    let mut store = RegistryStore::open_account_exclusive(&base.join("account.db"), &base.join("default-user.hive")).unwrap();
    let key = store.registry_mut().open_handle(Root::CurrentUser, r"Control Panel\Desktop").unwrap();
    store.registry_mut().set_value_handle(key, "Wallpaper", dword(1)).unwrap(); store.flush().unwrap(); drop(store);
    let store = RegistryStore::open_account_exclusive(&base.join("account.db"), &base.join("default-user.hive")).unwrap();
    let path = store.registry().open_key(Root::CurrentUser, r"Control Panel\Desktop").unwrap();
    assert_eq!(store.registry().query_value(&path, "Wallpaper"), Ok(dword(1)));
    drop(store);
    // No Default hive yet: only the predefined root. A malformed one fails.
    let empty = RegistryStore::open_account_exclusive(&base.join("fresh.db"), &base.join("absent.hive")).unwrap();
    assert_eq!(empty.registry().keys.len(), 1);
    fs::write(base.join("bad.hive"), b"not a hive").unwrap();
    assert!(matches!(RegistryStore::open_account_exclusive(&base.join("other.db"), &base.join("bad.hive")), Err(Error::InvalidFile)));
    assert!(!base.join("other.db").exists());
    let _ = fs::remove_dir_all(base);
}

#[test]
fn account_database_sheds_machine_copies_written_when_one_file_held_every_root() {
    let base = dir("legacy");
    let mut legacy = Registry::snapshot();
    let machine = legacy.create_key(Root::LocalMachine, r"Software\Wine").unwrap(); legacy.set_value(&machine, "Version", dword(1)).unwrap();
    let user = legacy.create_key(Root::CurrentUser, r"Software\Wine").unwrap(); legacy.set_value(&user, "Theme", dword(2)).unwrap();
    legacy.save(&base.join("account.db")).unwrap();
    let store = RegistryStore::open(&base.join("account.db"), Hive::Account).unwrap();
    assert!(!store.is_dirty(), "dropped machine records are rewritten away before the store serves");
    assert!(store.registry().open_key(Root::LocalMachine, r"Software\Wine").is_err());
    drop(store);
    let bytes = fs::read(base.join("account.db")).unwrap();
    assert!(!String::from_utf8_lossy(&bytes).contains("HKLM"));
    let (restored, dropped) = Registry::load(&base.join("account.db"), Hive::Account).unwrap();
    assert!(!dropped);
    let path = restored.open_key(Root::CurrentUser, r"Software\Wine").unwrap();
    assert_eq!(restored.query_value(&path, "Theme"), Ok(dword(2)));
    let _ = fs::remove_dir_all(base);
}

#[test]
fn a_departed_connection_releases_its_machine_handles() {
    let services = Services::start("release", true);
    let mut client = services.client();
    let key = handle(client.execute(Request::Create { root: Root::LocalMachine, subkey: "Software".into(), options: 0, access: ntsec::access::MAXIMUM_ALLOWED, security: None, class: Name::new() }).unwrap());
    drop(client);
    // The account worker drops its machine session; the machine service then
    // closes the handle that session held.
    let mut probe = services.machine_client();
    let untagged = KeyHandle(key.raw() & !MACHINE_TAG);
    let end = Instant::now() + Duration::from_secs(5);
    loop {
        if probe.execute(Request::QueryPath { key: untagged }).unwrap() == Response::Failure(Error::MissingKey) { break; }
        assert!(Instant::now() < end, "machine handle outlived its connection");
        thread::sleep(Duration::from_millis(10));
    }
}
