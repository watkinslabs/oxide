//! Machine setup inputs and launch (`31x§2`).
use super::*;
use crate::bootstrap::{BOOT_FLAG, WINEBOOT_COMMAND_LINE, WINEBOOT_WINDOWS_PATH};
use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::PermissionsExt;

const CONF: &str = "OXIDE_WINE_PROFILE=release\nOXIDE_WINDOWS_CONFIG_DIR=/var/lib/oxide/windows\nOXIDE_WINDOWS_RUNTIME=/usr/local/lib/oxide/windows\n\
OXIDE_WINDOWS_DLL_CATALOG=/usr/local/lib/oxide/windows/x86_64-windows\nOXIDE_WINDOWS_UNIXLIB=/usr/local/lib/oxide/windows/x86_64-unix\n\
OXIDE_WINDOWS_NLS=/usr/local/share/oxide/windows/nls/locale.nls\n";

#[test]
fn configuration_names_every_runtime_input_absolutely() {
    let config = RuntimeConfig::parse(CONF).unwrap();
    assert_eq!(config.config_dir, PathBuf::from("/var/lib/oxide/windows"));
    assert_eq!(config.dll_catalog, PathBuf::from("/usr/local/lib/oxide/windows/x86_64-windows"));
    assert_eq!(RuntimeConfig::parse(&CONF.replace("OXIDE_WINDOWS_CONFIG_DIR=/var/lib/oxide/windows\n", "")), Err(ConfigError::Missing("OXIDE_WINDOWS_CONFIG_DIR")));
    assert_eq!(RuntimeConfig::parse(&CONF.replace("NLS=/usr", "NLS=usr")), Err(ConfigError::Relative("OXIDE_WINDOWS_NLS")));
    assert_eq!(RuntimeConfig::parse(&format!("{CONF}garbage\n")), Err(ConfigError::Malformed(7)));
    let later = RuntimeConfig::parse(&format!("{CONF}# override\nOXIDE_WINDOWS_CONFIG_DIR=/srv/windows\n")).unwrap();
    assert_eq!(later.config_dir, PathBuf::from("/srv/windows"), "the last assignment wins, as in the wrapper's shell");
}

#[test]
fn machine_setup_is_the_session_setup_launch_on_the_machine_configuration() {
    let config = RuntimeConfig::parse(CONF).unwrap();
    let args = config.setup_command(Path::new(SETUP_SOCKET), Path::new(SETUP_DATABASE));
    let text: Vec<&str> = args.iter().map(|arg| arg.to_str().unwrap()).collect();
    assert_eq!(text, [BOOT_FLAG, "/usr/local/lib/oxide/windows/x86_64-windows/wineboot.exe", WINEBOOT_WINDOWS_PATH, WINEBOOT_COMMAND_LINE,
        "x86_64", "/var/lib/oxide/windows", "/usr/local/lib/oxide/windows", "/usr/local/lib/oxide/windows/x86_64-windows",
        "/usr/local/lib/oxide/windows/x86_64-unix", "/usr/local/share/oxide/windows/nls/locale.nls", SETUP_SOCKET, SETUP_DATABASE]);
    // A session's setup differs only in its registry endpoint and database.
    let launch: Vec<OsString> = ["/img", "C:\\x", "x", "x86_64", "/var/lib/oxide/windows", "/usr/local/lib/oxide/windows",
        "/usr/local/lib/oxide/windows/x86_64-windows", "/usr/local/lib/oxide/windows/x86_64-unix",
        "/usr/local/share/oxide/windows/nls/locale.nls", SETUP_SOCKET, SETUP_DATABASE].into_iter().map(OsString::from).collect();
    assert_eq!(crate::bootstrap::setup_arguments(&launch).unwrap(), args);
}

/// The installer's observable record contract, as `wineboot --init` applies
/// it to `<config>\.update-timestamp`: a read-write open that fails other
/// than for absence installs nothing; an absent record is created; a record
/// holding the reference time or `disable` installs nothing; otherwise the
/// record is rewritten and the install runs.
fn installer_runs(config: &Path, inf_mtime: u64) -> bool {
    let record = config.join(".update-timestamp");
    let mut file = match fs::OpenOptions::new().read(true).write(true).open(&record) {
        Ok(mut file) => {
            let mut text = String::new();
            if file.read_to_string(&mut text).is_ok() {
                if text.starts_with("disable") || text.trim().parse::<u64>().ok() == Some(inf_mtime) { return false; }
            }
            file.seek(SeekFrom::Start(0)).unwrap(); file.set_len(0).unwrap(); file
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => match fs::OpenOptions::new().write(true).create(true).truncate(true).open(&record) {
            Ok(file) => file, Err(_) => return false,
        },
        Err(_) => return false,
    };
    file.write_all(format!("{inf_mtime}\n").as_bytes()).is_ok()
}

fn config_dir(tag: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!("oxide-machine-config-{tag}-{}", std::process::id()));
    let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o755));
    let _ = fs::remove_dir_all(&path); fs::create_dir_all(&path).unwrap(); path
}

#[test]
fn only_the_owner_of_the_configuration_directory_installs() {
    // SAFETY: geteuid takes no arguments and cannot fail.
    if unsafe { libc::geteuid() } == 0 { return; } // root bypasses the modes this models
    // Root: the machine configuration directory and record are its own.
    let dir = config_dir("root");
    assert!(installer_runs(&dir, 100), "first boot installs");
    assert_eq!(fs::read_to_string(dir.join(".update-timestamp")).unwrap(), "100\n");
    assert!(!installer_runs(&dir, 100), "an unchanged wine.inf installs nothing");
    assert!(installer_runs(&dir, 200), "a new wine.inf reinstalls");
    // An account: the record exists and is not writable by it (0644 root,
    // modelled by a read-only record), so the read-write open fails.
    fs::set_permissions(dir.join(".update-timestamp"), fs::Permissions::from_mode(0o444)).unwrap();
    assert!(!installer_runs(&dir, 300), "an account never installs, even with a newer wine.inf");
    assert_eq!(fs::read_to_string(dir.join(".update-timestamp")).unwrap(), "200\n", "the account leaves the record alone");
    fs::remove_dir_all(&dir).unwrap();
    // Before machine setup ever ran: the directory is not the account's (0755 root).
    let dir = config_dir("account-first");
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o555)).unwrap();
    assert!(!installer_runs(&dir, 100), "an account cannot create the record either");
    assert!(!dir.join(".update-timestamp").exists());
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
    fs::remove_dir_all(&dir).unwrap();
}
