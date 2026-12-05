//! Audio endpoint store descriptor (`31ac§3`).
use super::*;
use std::num::NonZeroUsize;
use std::os::unix::net::UnixListener;
use windows_registry::ntsec::{access::{access_check, KEY, KEY_CREATE_SUB_KEY, KEY_SET_VALUE}, assign, Subject};
use windows_registry::{serve_listener, Hive, RegistryStore, Role, ServerLimits};

fn uid() -> u32 {
    // SAFETY: getuid takes no arguments, cannot fail and touches no memory of this test.
    unsafe { libc::getuid() }
}

/// Setup writes the descriptor on a new key and re-secures an existing one;
/// a standard user may then create endpoint keys and set their properties
/// anywhere below, and nowhere else in the machine hive.
#[test]
fn setup_lets_users_write_endpoint_keys_only_below_the_audio_store() {
    let base = std::env::temp_dir().join(format!("oxide-audio-endpoints-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base); std::fs::create_dir_all(&base).unwrap();
    let socket = base.join("machine.sock");
    let store = RegistryStore::open_exclusive(&base.join("machine.db"), Hive::Machine).unwrap();
    let listener = UnixListener::bind(&socket).unwrap();
    std::thread::spawn(move || serve_listener(listener, store, ServerLimits { max_clients: NonZeroUsize::new(4).unwrap() }, Role::Machine { peers: windows_registry::Peers::As(windows_registry::ntsec::Subject::from_unix(0, 0, &[])) }));
    let mut client = Client::connect(&socket).unwrap();
    record(&mut client).unwrap();
    record(&mut client).unwrap();
    let key = match client.execute(Request::Open { root: Root::LocalMachine, subkey: AUDIO_KEY.into(), access: KEY_READ, options: 0 }).unwrap() { Response::Handle { handle, .. } => handle, other => panic!("{other:?}") };
    let stored = match client.execute(Request::QuerySecurity { key, info: OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION }).unwrap() { Response::Bytes(bytes) => Descriptor::decode(&bytes).unwrap(), other => panic!("{other:?}") };
    assert_eq!(stored, descriptor());
    let user = Subject::from_unix(4242, 4242, &[]);
    assert_eq!(access_check(&stored, &user, KEY_READ | KEY_WRITE, &KEY), Ok(KEY_READ | KEY_WRITE));
    let endpoint = assign(Some(&stored), None, &user, true, &KEY).unwrap();
    let properties = assign(Some(&endpoint), None, &user, true, &KEY).unwrap();
    assert_eq!(access_check(&properties, &user, KEY_SET_VALUE | KEY_CREATE_SUB_KEY, &KEY), Ok(KEY_SET_VALUE | KEY_CREATE_SUB_KEY));
    let other = Subject::from_unix(4343, 4343, &[]);
    assert_eq!(access_check(&properties, &other, KEY_SET_VALUE, &KEY), Ok(KEY_SET_VALUE), "every account writes the shared store");
    let parent = match client.execute(Request::Open { root: Root::LocalMachine, subkey: r"Software\Microsoft\Windows\CurrentVersion\MMDevices".into(), access: KEY_READ, options: 0 }).unwrap() { Response::Handle { handle, .. } => handle, other => panic!("{other:?}") };
    let parent = match client.execute(Request::QuerySecurity { key: parent, info: DACL_SECURITY_INFORMATION | OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION }).unwrap() { Response::Bytes(bytes) => Descriptor::decode(&bytes).unwrap(), other => panic!("{other:?}") };
    assert!(access_check(&parent, &user, KEY_CREATE_SUB_KEY, &KEY).is_err(), "the grant does not reach above the store");
    drop(client); let _ = std::fs::remove_dir_all(base);
}
