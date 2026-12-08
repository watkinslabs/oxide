//! Registry service endpoint (`31ac§3`).
//!
//! `registryd --machine [<socket> <database>]`: system service over the
//! machine hive, run as root; a socket-activated start serves the passed
//! listener instead of binding `<socket>`. `registryd <socket> <database>
//! [<machine-socket> <default-user-hive>]`: one account's service over its
//! HKCU, forwarding machine roots to the system service; socket-activated by
//! the account's service manager, it serves the passed listener.

use std::env;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::num::NonZeroUsize;

use windows_registry::{serve_listener, RegistryStore, Role, ServerLimits};
use windows_registry::paths::{DEFAULT_USER_HIVE, MACHINE_DATABASE, MACHINE_SOCKET};

const MAX_ACTIVE_CLIENTS: NonZeroUsize = NonZeroUsize::new(128).unwrap();
const MACHINE_FLAG: &str = "--machine";
/// Every account connects to the system endpoint; its directory is listable.
const MACHINE_DIR_MODE: u32 = 0o755;
const MACHINE_SOCKET_MODE: u32 = 0o666;

fn main() -> ExitCode {
    // Before any thread: the stop writer commits on the service manager's stop.
    if let Err(error) = windows_registry::shutdown::block_stop_signal() { eprintln!("registryd: stop signal: {error}"); return ExitCode::from(1); }
    let args: Vec<PathBuf> = env::args_os().skip(1).map(PathBuf::from).collect();
    if args.first().is_some_and(|arg| arg.as_os_str() == MACHINE_FLAG) {
        let (socket, database) = match &args[1..] {
            [] => (PathBuf::from(MACHINE_SOCKET), PathBuf::from(MACHINE_DATABASE)),
            [socket, database] => (socket.clone(), database.clone()),
            _ => { usage(); return ExitCode::from(2); }
        };
        let passed = match windows_registry::activation::inherited_listener() {
            Ok(passed) => passed,
            Err(error) => { eprintln!("registryd: socket activation: {error}"); return ExitCode::from(1); }
        };
        for path in [&socket, &database] { if let Err(error) = machine_dir(path) { eprintln!("cannot prepare {}: {error}", path.display()); return ExitCode::from(1); } }
        let store = RegistryStore::open_exclusive(&database, windows_registry::Hive::Machine);
        return run(&socket, &database, store, Role::Machine { peers: windows_registry::Peers::Credentials }, Some(MACHINE_SOCKET_MODE), passed);
    }
    let (socket, database, machine, default_user) = match args.as_slice() {
        [socket, database] => (socket, database, PathBuf::from(MACHINE_SOCKET), PathBuf::from(DEFAULT_USER_HIVE)),
        [socket, database, machine, default_user] => (socket, database, machine.clone(), default_user.clone()),
        _ => { usage(); return ExitCode::from(2); }
    };
    // An account service is socket-activated by the account's service
    // manager (`31ac§3`); started by hand it binds the socket itself.
    let passed = match windows_registry::activation::inherited_listener() {
        Ok(passed) => passed,
        Err(error) => { eprintln!("registryd: socket activation: {error}"); return ExitCode::from(1); }
    };
    if let Some(parent) = database.parent() { if let Err(error) = fs::create_dir_all(parent) { eprintln!("cannot prepare {}: {error}", parent.display()); return ExitCode::from(1); } }
    let store = RegistryStore::open_account_exclusive(database, &default_user).map(|mut store| { logon(&mut store, &machine); store });
    run(socket, database, store, Role::Account { machine }, None, passed)
}

/// Loading the account hive is the logon: write its volatile environment
/// before the first caller is served. A machine service that cannot be
/// reached, or an account with no profile record, leaves the key unwritten
/// and is reported. # C: O(1) requests
fn logon(store: &mut RegistryStore, machine: &Path) {
    use windows_registry::logon::{machine_facts, volatile_values, Logon};
    // SAFETY: getuid reads the calling process's credentials and cannot fail.
    let uid = unsafe { libc::getuid() };
    let Some(user) = account_name(uid) else { eprintln!("registryd: logon: uid {uid} has no account"); return; };
    let (profile, computer) = match machine_facts(machine, uid) {
        Ok(Some(facts)) => facts,
        Ok(None) => { eprintln!("registryd: logon: uid {uid} has no profile record"); return; }
        Err(error) => { eprintln!("registryd: logon: {}: {error}", machine.display()); return; }
    };
    let (app_data, local_app_data) = store.logon_shell_folders();
    let values = volatile_values(&Logon { user, profile, computer, app_data, local_app_data });
    if let Err(error) = store.write_logon_environment(&values) { eprintln!("registryd: logon: volatile environment: {error:?}"); }
}

/// Account name of `uid` from the password database. # C: O(1)
fn account_name(uid: u32) -> Option<String> {
    let mut buffer = vec![0u8; 16384];
    // SAFETY: an all-zero passwd is a valid out-record that getpwuid_r fills.
    let mut entry: libc::passwd = unsafe { std::mem::zeroed() };
    let mut result: *mut libc::passwd = std::ptr::null_mut();
    // SAFETY: getpwuid_r writes only into the local record and buffer, whose sizes are passed.
    let status = unsafe { libc::getpwuid_r(uid, &mut entry, buffer.as_mut_ptr().cast(), buffer.len(), &mut result) };
    if status != 0 || result.is_null() { return None; }
    // SAFETY: a successful lookup leaves pw_name NUL-terminated inside `buffer`, which is still live.
    Some(unsafe { std::ffi::CStr::from_ptr(entry.pw_name) }.to_str().ok()?.to_owned())
}

fn run(socket: &Path, database: &Path, store: Result<RegistryStore, windows_registry::Error>, role: Role, mode: Option<u32>, passed: Option<UnixListener>) -> ExitCode {
    // A passed listener is the service manager's: it owns the socket file and its mode.
    let store = match store {
        Ok(store) => store,
        // One service per database. A second launch is a normal outcome:
        // the shared service is already up and owns the live socket.
        Err(windows_registry::Error::AlreadyServing) => {
            eprintln!("registryd: already serving {}", database.display());
            return ExitCode::SUCCESS;
        }
        Err(error) => { eprintln!("cannot open registry: {error:?}"); return ExitCode::from(1); }
    };
    let listener = match passed {
        Some(listener) => listener,
        None => {
            // Only the service that owns the database lock may replace the socket, so
            // this can never unlink an endpoint another service is still serving.
            let _ = fs::remove_file(socket);
            let listener = match UnixListener::bind(socket) { Ok(listener) => listener, Err(error) => { eprintln!("cannot bind registry socket: {error}"); return ExitCode::from(1); } };
            if let Some(mode) = mode {
                if let Err(error) = fs::set_permissions(socket, fs::Permissions::from_mode(mode)) { eprintln!("cannot open registry socket to accounts: {error}"); return ExitCode::from(1); }
            }
            listener
        }
    };
    match serve_listener(listener, store, ServerLimits { max_clients: MAX_ACTIVE_CLIENTS }, role) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => { eprintln!("registry listener failed: {error}"); ExitCode::from(1) }
    }
}

/// Create the machine service's parent directory, root-owned and listable.
fn machine_dir(path: &Path) -> std::io::Result<()> {
    let Some(parent) = path.parent() else { return Ok(()) };
    if parent.is_dir() { return Ok(()); }
    fs::create_dir_all(parent)?;
    fs::set_permissions(parent, fs::Permissions::from_mode(MACHINE_DIR_MODE))
}

fn usage() { eprintln!("usage: registryd --machine [<socket> <database>] | registryd <socket> <database> [<machine-socket> <default-user-hive>]"); }
