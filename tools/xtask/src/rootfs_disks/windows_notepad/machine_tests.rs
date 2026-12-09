//! Machine-scope staging: unit ordering as data and the staged tree.
use super::*;

/// `key=value` lines of one unit section.
fn lines<'a>(text: &'a str, key: &str) -> Vec<&'a str> {
    text.lines().filter_map(|line| line.strip_prefix(key).and_then(|rest| rest.strip_prefix('='))).flat_map(str::split_whitespace).collect()
}

#[test]
fn setup_runs_after_the_registry_and_before_any_account_session() {
    let setup = setup_text();
    assert!(lines(setup, "After").contains(&REGISTRY_SOCKET_UNIT) && lines(setup, "After").contains(&REGISTRY_SERVICE_UNIT));
    assert!(lines(setup, "Requires").contains(&REGISTRY_SOCKET_UNIT));
    assert_eq!(lines(setup, "Before"), ["systemd-user-sessions.service"]);
    // Ready after the install; the process stays, serving the setup
    // account's HKCU to the machine services it started.
    assert_eq!(lines(setup, "Type"), ["notify"]);
    assert!(!setup.contains("RemainAfterExit"), "the main process is the registry owner; it does not exit");
    assert_eq!(lines(setup, "ExecStart"), [SETUP_BIN]);
    assert!(!setup.contains("User="), "machine setup is root");
    assert_eq!(lines(setup, "TimeoutStartSec"), ["infinity"], "the install is bounded by nothing but its own completion");
    let registry = registry_text();
    assert_eq!(lines(registry, "ExecStart"), ["/usr/local/bin/registryd", "--machine"]);
    assert!(lines(registry, "Before").contains(&SETUP_UNIT) && lines(registry, "Before").contains(&"systemd-user-sessions.service"));
    let socket = socket_text();
    assert_eq!(lines(socket, "ListenStream"), ["/run/oxide/windows/registry.sock"]);
    assert_eq!(lines(socket, "SocketMode"), ["0666"], "every account connects; authority is by peer credentials");
    let dropin = dropin_text();
    assert_eq!((lines(dropin, "Requires"), lines(dropin, "After")), (vec![SETUP_UNIT], vec![SETUP_UNIT]));
}

#[test]
fn the_layout_holds_a_root_owned_configuration_directory_and_vendor_units() {
    let mut tree = super::super::tree::Tree::default();
    add(&mut tree, Path::new("/bin/true")).unwrap();
    let config = tree.get(CONFIG_DIR).unwrap();
    assert_eq!((config.mode, config.gid), (0o755, 0));
    assert_eq!(tree.get(SETUP_BIN).unwrap().mode, 0o755);
    for unit in [REGISTRY_SOCKET_UNIT, REGISTRY_SERVICE_UNIT, SETUP_UNIT] {
        assert!(tree.get(&format!("/usr/lib/systemd/system/{unit}")).is_some(), "{unit}");
    }
    assert!(tree.get(&format!("/usr/lib/systemd/system/user@.service.d/{DROPIN}")).is_some());
}
