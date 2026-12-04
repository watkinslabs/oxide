//! Machine-scope staging: unit ordering as data and the staged tree.
use super::*;
use std::process::Command;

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

fn debugfs_output(image: &Path, request: &str) -> String {
    let output = Command::new("debugfs").args(["-R", request]).arg(image).output().unwrap();
    String::from_utf8_lossy(&output.stdout).into_owned()
}

#[test]
fn staging_lays_down_a_root_owned_configuration_directory_and_enabled_units() {
    let dir = std::env::temp_dir().join(format!("oxide-machine-stage-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir); fs::create_dir_all(&dir).unwrap();
    let image = dir.join("root.img");
    fs::File::create(&image).unwrap().set_len(16 * 1024 * 1024).unwrap();
    assert!(Command::new("mkfs.ext4").args(["-q", "-F"]).arg(&image).status().unwrap().success());
    let setup = dir.join("windows-setup");
    fs::write(&setup, b"\x7fELF setup").unwrap();
    stage(&image, &setup).unwrap();
    let config = debugfs_output(&image, &format!("stat {CONFIG_DIR}"));
    assert!(config.contains("Type: directory") && config.contains("Mode:  0755") && config.contains("User:     0   Group:     0"), "{config}");
    let program = debugfs_output(&image, &format!("stat {SETUP_BIN}"));
    assert!(program.contains("Type: regular") && program.contains("Mode:  0755"), "{program}");
    for unit in [REGISTRY_SOCKET_UNIT, REGISTRY_SERVICE_UNIT, SETUP_UNIT] {
        assert!(debugfs_output(&image, &format!("stat {UNIT_DIR}/{unit}")).contains("Type: regular"), "{unit}");
    }
    assert!(debugfs_output(&image, &format!("stat {DROPIN_DIR}/{DROPIN}")).contains("Type: regular"));
    for (wants, unit) in ENABLED {
        let link = debugfs_output(&image, &format!("stat {wants}/{unit}"));
        assert!(link.contains("Type: symlink") && link.contains(&format!("../{unit}")), "{wants}/{unit}: {link}");
    }
    // Staging again replaces the links rather than failing on them.
    stage(&image, &setup).unwrap();
    fs::remove_dir_all(dir).unwrap();
}
