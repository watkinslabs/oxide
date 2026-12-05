//! Machine profile record contract (`31x§2`).
use super::*;
use std::num::NonZeroUsize;
use std::os::unix::net::UnixListener;
use windows_registry::{serve_listener, Hive, RegistryStore, Role, ServerLimits};

fn uid() -> u32 {
    // SAFETY: getuid takes no arguments and cannot fail.
    unsafe { libc::getuid() }
}

/// A machine service whose administrator is `administrator`; returns its endpoint.
fn machine(tag: &str, administrator: bool) -> (std::path::PathBuf, std::path::PathBuf) {
    let base = std::env::temp_dir().join(format!("oxide-profile-list-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base); std::fs::create_dir_all(&base).unwrap();
    let socket = base.join("machine.sock");
    let store = RegistryStore::open_exclusive(&base.join("machine.db"), Hive::Machine).unwrap();
    let listener = UnixListener::bind(&socket).unwrap();
    std::thread::spawn(move || serve_listener(listener, store, ServerLimits { max_clients: NonZeroUsize::new(4).unwrap() }, Role::Machine { peers: windows_registry::Peers::As(if administrator { windows_registry::ntsec::Subject::from_unix(0, 0, &[]) } else { windows_registry::ntsec::Subject::from_unix(uid(), uid(), &[]) }) }));
    (base, socket)
}

#[test]
fn the_sid_is_the_one_the_accounts_tokens_carry() {
    assert_eq!(account_sid(1000), "S-1-5-21-0-0-0-1000");
    assert_eq!(account_sid(0), "S-1-5-21-0-0-0-0");
    let (key, values) = entry(1000, "oxide");
    assert_eq!(key, r"Software\Microsoft\Windows NT\CurrentVersion\ProfileList\S-1-5-21-0-0-0-1000");
    assert_eq!(values[0].0, "ProfileImagePath");
    assert_eq!(values[0].1.data, r"C:\users\oxide".encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect::<Vec<u8>>());
    assert_eq!((values[1].0, values[1].1.kind, values[1].1.data.as_slice()), ("Flags", ValueType::Dword, &[0u8, 0, 0, 0][..]));
}

#[test]
fn root_records_the_profile_and_an_account_cannot() {
    let (base, socket) = machine("root", true);
    let mut client = Client::connect(&socket).unwrap();
    record(&mut client, 1000, "oxide").unwrap();
    let (subkey, values) = entry(1000, "oxide");
    let Ok(Response::Handle { handle: key, .. }) = client.execute(Request::Open { root: Root::LocalMachine, subkey: subkey.into(), access: windows_registry::ntsec::access::MAXIMUM_ALLOWED, options: 0 }) else { panic!("record missing") };
    for (name, value) in values { assert_eq!(client.execute(Request::Query { key, name: name.into() }).unwrap(), Response::Value(value)); }
    std::fs::remove_dir_all(base).unwrap();
    // Not the administrator: the machine hive refuses the record.
    let (base, socket) = machine("account", false);
    assert!(record(&mut Client::connect(&socket).unwrap(), 1000, "oxide").is_err());
    std::fs::remove_dir_all(base).unwrap();
}

#[test]
fn the_account_is_registered_in_the_user_hive_list_as_a_link_to_its_hive() {
    use windows_registry::registry_wire::REG_OPTION_OPEN_LINK;
    let (base, socket) = machine("hive-list", true);
    let mut client = Client::connect(&socket).unwrap();
    record(&mut client, 1000, "oxide").unwrap();
    record(&mut client, 1000, "oxide").unwrap();
    let open = |options| Request::Open { root: Root::Users, subkey: account_sid(1000).into(), access: windows_registry::ntsec::access::KEY_READ, options };
    assert!(matches!(client.execute(open(REG_OPTION_OPEN_LINK)), Ok(Response::Handle { .. })), "the registration itself");
    assert_eq!(client.execute(open(0)).unwrap(), Response::Reparse { target: format!(r"\Registry\User\{}", account_sid(1000)).into(), rest: windows_registry::Name::new() });
    let Ok(Response::Keys(keys)) = client.execute(Request::EnumKeys { key: windows_registry::Registry::root_handle(Root::Users) }) else { panic!("enumerate") };
    assert_eq!(keys, vec![".Default".to_string(), account_sid(1000)]);
    let _ = std::fs::remove_dir_all(base);
}
