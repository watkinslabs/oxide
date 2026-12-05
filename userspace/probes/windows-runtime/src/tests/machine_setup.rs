//! Machine setup inputs and launch (`31x§2`).
use super::*;
use std::ffi::OsStr;
use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

/// Machine setup starts the system folder's installer itself, natively, as
/// the setup account, in bootstrap mode; no launcher stands between.
#[test]
fn machine_setup_execs_the_system_folders_installer() {
    let command = installer_command("root");
    assert_eq!(command.get_program(), OsStr::new("/windows/c/windows/system32/wineboot.exe"));
    assert_eq!(installer_arguments(&command), ["--init"]);
    let env: Vec<_> = command.get_envs().map(|(name, value)| (name.to_owned(), value.map(OsStr::to_owned))).collect();
    assert!(env.contains(&(BOOTSTRAP_MODE.into(), Some("1".into()))));
    assert!(env.contains(&("USER".into(), Some("root".into()))));
    // Root's account endpoint, which the kernel connects the installer to.
    let mut root = [0u8; 64];
    let len = winlayout::account_registry_socket(0, &mut root);
    assert_eq!(SETUP_SOCKET.as_bytes(), &root[..len]);
}

#[test]
fn only_a_clean_installer_exit_completes_setup() {
    assert!(setup_completed(&SetupOutcome::Exited(Some(0))));
    assert!(!setup_completed(&SetupOutcome::Exited(Some(1))));
    assert!(!setup_completed(&SetupOutcome::Exited(None)));
    assert!(!setup_completed(&SetupOutcome::SpawnFailed(std::io::ErrorKind::NotFound)));
}

#[test]
fn account_name_strips_path_components_and_has_a_fallback() {
    assert_eq!(account_name(Some("bob")), "bob");
    assert_eq!(account_name(Some("dom\\carol")), "carol");
    assert_eq!(account_name(Some("/x/dave")), "dave");
    assert!(!account_name(None).is_empty());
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
