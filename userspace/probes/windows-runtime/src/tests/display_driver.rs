//! Desktop-process graphics driver selection (`31fl§6`, `31ac§3`).
use super::*;
use std::num::NonZeroUsize;
use std::os::unix::net::UnixListener;
use windows_registry::{export_default_user, serve_listener, Hive, RegistryStore, Role, ServerLimits};

#[test]
fn the_list_names_only_the_null_driver() {
    assert_eq!((DRIVERS_KEY, GRAPHICS_VALUE, NULL_DRIVER), (r"Software\Wine\Drivers", "Graphics", "null"));
    let value = graphics_value();
    assert_eq!(value.kind, ValueType::String);
    assert_eq!(value.data, [b'n', 0, b'u', 0, b'l', 0, b'l', 0, 0, 0]);
}

/// Setup writes the selection into its account HKCU; the exported Default
/// user hive carries it, so a new account's desktop process reads it.
#[test]
fn setup_selection_reaches_a_new_account() {
    let base = std::env::temp_dir().join(format!("oxide-display-driver-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base); std::fs::create_dir_all(&base).unwrap();
    let (database, socket, hive) = (base.join("setup-user.db"), base.join("setup.sock"), base.join("default-user.hive"));
    let store = RegistryStore::open_exclusive(&database, Hive::Account).unwrap();
    let listener = UnixListener::bind(&socket).unwrap();
    let role = Role::Account { machine: base.join("machine.sock") };
    std::thread::spawn(move || serve_listener(listener, store, ServerLimits { max_clients: NonZeroUsize::new(4).unwrap() }, role));
    let mut client = Client::connect(&socket).unwrap();
    record(&mut client).unwrap();
    // A second setup run rewrites the same value.
    record(&mut client).unwrap();
    assert_eq!(client.execute(Request::Flush { key: windows_registry::Registry::root_handle(Root::CurrentUser) }).unwrap(), Response::Success);
    export_default_user(&database, r"C:\users\root", &hive).unwrap();
    let account = RegistryStore::open_account_exclusive(&base.join("account.db"), &hive).unwrap();
    let key = account.registry().open_key(Root::CurrentUser, DRIVERS_KEY).unwrap();
    assert_eq!(account.registry().query_value(&key, GRAPHICS_VALUE), Ok(graphics_value()));
    std::fs::remove_dir_all(base).unwrap();
}
