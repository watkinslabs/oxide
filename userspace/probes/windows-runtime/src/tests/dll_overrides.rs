//! Installed-layer load orders reach a new account (`31p§3`, `31ac§3`).
use super::*;
use std::num::NonZeroUsize;
use std::os::unix::net::UnixListener;
use windows_registry::{export_default_user, serve_listener, Hive, RegistryStore, Role, ServerLimits};

#[test]
fn list_lines_are_module_order_pairs() {
    assert_eq!(parse("d3d11=native\n\ndxgi=n,b\n").unwrap(), [("d3d11".to_owned(), "native".to_owned()), ("dxgi".to_owned(), "n,b".to_owned())]);
    assert_eq!(parse("").unwrap(), []);
    for bad in ["d3d11", "=native", "d3d11=", "a=b\nc"] { assert!(parse(bad).is_err(), "{bad}"); }
    assert_eq!(order_value("native").data, [b'n', 0, b'a', 0, b't', 0, b'i', 0, b'v', 0, b'e', 0, 0, 0]);
}

/// Setup records the list in its account HKCU; the exported Default user
/// hive carries each value where the module loader reads it.
#[test]
fn setup_orders_reach_a_new_account() {
    let base = std::env::temp_dir().join(format!("oxide-dll-overrides-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base); std::fs::create_dir_all(&base).unwrap();
    let (database, socket, hive) = (base.join("setup-user.db"), base.join("setup.sock"), base.join("default-user.hive"));
    let store = RegistryStore::open_exclusive(&database, Hive::Account).unwrap();
    let listener = UnixListener::bind(&socket).unwrap();
    let role = Role::Account { machine: base.join("machine.sock") };
    std::thread::spawn(move || serve_listener(listener, store, ServerLimits { max_clients: NonZeroUsize::new(4).unwrap() }, role));
    let mut client = Client::connect(&socket).unwrap();
    let list = parse("d3d11=native\ndxgi=native\n").unwrap();
    record(&mut client, &list).unwrap();
    // A second setup run rewrites the same values.
    record(&mut client, &list).unwrap();
    assert_eq!(client.execute(Request::Flush { key: windows_registry::Registry::root_handle(Root::CurrentUser) }).unwrap(), Response::Success);
    export_default_user(&database, r"C:\users\root", &hive).unwrap();
    let account = RegistryStore::open_account_exclusive(&base.join("account.db"), &hive).unwrap();
    let key = account.registry().open_key(Root::CurrentUser, OVERRIDES_KEY).unwrap();
    for module in ["d3d11", "dxgi"] { assert_eq!(account.registry().query_value(&key, module), Ok(order_value("native")), "{module}"); }
    std::fs::remove_dir_all(base).unwrap();
}
