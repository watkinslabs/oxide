//! `windows-setup`: machine setup (`31x§2`), run as root at every boot by
//! `oxide-windows-setup.service` before any account session starts. Serves
//! the setup account's HKCU (machine roots go to the system registry
//! service), execs the system folder's installer (`31e§2`), exports the Default
//! user hive (`31ac§3`) and the Default profile template (`31x§2`), reports
//! the unit ready, then keeps serving: the machine services the install
//! started (service manager, Plug and Play, driver hosts) run as the setup
//! account and reach the registry through this endpoint for their lifetime.

use std::fs;
use std::num::NonZeroUsize;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use windows_registry::paths::{DEFAULT_USER_HIVE, MACHINE_CONFIG_DIR, MACHINE_SOCKET};
use windows_registry::{export_default_user, serve_listener, Client, Hive, Registry, RegistryStore, Request, Response, Role, Root, ServerLimits};
use windows_runtime::{audio_endpoints, default_profile, display_driver, dll_overrides, service_ready};
use windows_runtime::profile::USERS_DIR;
use windows_runtime::machine_setup::{account_name, installer_command, run_installer, setup_completed, SETUP_DATABASE, SETUP_SOCKET, SETUP_SOCKET_DIR_MODE};

const MAX_CLIENTS: NonZeroUsize = NonZeroUsize::new(128).unwrap();
const CONFIG_DIR_MODE: u32 = 0o755;

fn main() -> ExitCode {
    match setup() { Ok(()) => ExitCode::SUCCESS, Err(error) => { eprintln!("windows-setup: {error}"); ExitCode::from(1) } }
}

fn setup() -> Result<(), String> {
    // Before any thread: a stop commits the setup account's HKCU (`31ac§3`).
    windows_registry::shutdown::block_stop_signal().map_err(|error| format!("stop signal: {error}"))?;
    // Read before any child starts: only this process reports readiness.
    let notify = std::env::var(service_ready::NOTIFY_SOCKET).ok();
    // SAFETY: setup() runs on the main thread before any thread is spawned, so
    // no concurrent reader of the environment exists while NOTIFY_SOCKET is removed.
    unsafe { std::env::remove_var(service_ready::NOTIFY_SOCKET); }
    // One machine configuration directory: the one the registry service keeps
    // the machine hive in is the one every start names (`WINECONFIGDIR`).
    let config_dir = Path::new(MACHINE_CONFIG_DIR);
    directory(config_dir, CONFIG_DIR_MODE)?;
    let socket = PathBuf::from(SETUP_SOCKET);
    let socket_dir = socket.parent().ok_or("setup socket has no directory")?;
    directory(socket_dir, SETUP_SOCKET_DIR_MODE)?;
    let store = RegistryStore::open_exclusive(Path::new(SETUP_DATABASE), Hive::Account).map_err(|error| format!("{SETUP_DATABASE}: {error:?}"))?;
    // The database lock is held, so no other setup serves this socket.
    let _ = fs::remove_file(&socket);
    let listener = UnixListener::bind(&socket).map_err(|error| format!("{SETUP_SOCKET}: {error}"))?;
    let role = Role::Account { machine: PathBuf::from(MACHINE_SOCKET) };
    let server = std::thread::Builder::new().name("setup-registry".into())
        .spawn(move || serve_listener(listener, store, ServerLimits { max_clients: MAX_CLIENTS }, role))
        .map_err(|error| format!("registry thread: {error}"))?;
    // The desktop process an install may start reads its graphics driver
    // list from this HKCU; it exists before the installer runs.
    display_driver::record(&mut Client::connect(&socket).map_err(|error| format!("{SETUP_SOCKET}: {error}"))?)
        .map_err(|error| format!("setup account graphics driver: {error}"))?;
    // The audio endpoint store exists with its descriptor before any account
    // session's mmdevapi writes endpoints into it.
    audio_endpoints::record(&mut Client::connect(&socket).map_err(|error| format!("{SETUP_SOCKET}: {error}"))?)
        .map_err(|error| format!("audio endpoint store: {error}"))?;
    // Load orders of the compatibility layers installed into the system
    // folder; an image without one lists none.
    let overrides = match fs::read_to_string(winlayout::DLL_OVERRIDES) {
        Ok(text) => dll_overrides::parse(&text).map_err(|error| format!("{}: {error}", winlayout::DLL_OVERRIDES))?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(error) => return Err(format!("{}: {error}", winlayout::DLL_OVERRIDES)),
    };
    dll_overrides::record(&mut Client::connect(&socket).map_err(|error| format!("{SETUP_SOCKET}: {error}"))?, &overrides)
        .map_err(|error| format!("module load orders: {error}"))?;
    // The account name the installer publishes is the one its profile is
    // built under, and so the Default profile's source below.
    let account = account_name(std::env::var("USER").ok().as_deref());
    let outcome = run_installer(installer_command(&account));
    eprintln!("windows-setup: installer outcome={outcome:?}");
    // A failed setup leaves the last Default user hive in place.
    if !setup_completed(&outcome) { return Err(format!("installer did not complete: {outcome:?}")); }
    // The system folder's and the install folders' descriptors grant
    // Administrators modify on every folder of them; an account holding that
    // group writes them as an administrator writes `C:\windows` and
    // `C:\Program Files` (`31x§2`).
    let granted = windows_runtime::machine_tree::grant_machine(Path::new(MACHINE_BASE), windows_registry::ntsec::subject::ADMINISTRATORS_GID)
        .map_err(|error| format!("machine tree: {error}"))?;
    eprintln!("windows-setup: machine tree administrators grant dirs={}", granted.dirs);
    // Every request the installer made has been answered; commit them before
    // reading the database back.
    let mut client = Client::connect(&socket).map_err(|error| format!("{SETUP_SOCKET}: {error}"))?;
    match client.execute(Request::Flush { key: Registry::root_handle(Root::CurrentUser) }) {
        Ok(Response::Success) => {}
        other => return Err(format!("setup account flush: {other:?}")),
    }
    // Values naming the setup account's own profile are generalized to the
    // profile of whichever account the hive is copied into.
    let profile = windows_runtime::profile_list::profile_path(&account);
    let keys = export_default_user(Path::new(SETUP_DATABASE), &profile, Path::new(DEFAULT_USER_HIVE)).map_err(|error| format!("{DEFAULT_USER_HIVE}: {error:?}"))?;
    eprintln!("windows-setup: default user hive keys={keys}");
    // The profile the installer built for the setup account, under the name
    // the installer published, becomes the Default profile template.
    let users = Path::new(USERS_DIR);
    let copied = default_profile::publish(&users.join(&account), users).map_err(|error| format!("{}: {error}", default_profile::template(users).display()))?;
    eprintln!("windows-setup: default profile from {account} dirs={} files={}", copied.dirs, copied.files);
    service_ready::notify_ready(notify.as_deref()).map_err(|error| format!("{}: {error}", service_ready::NOTIFY_SOCKET))?;
    // The endpoint outlives setup: its clients are the machine services.
    match server.join() {
        Ok(Ok(())) => Err("setup account registry stopped serving".into()),
        Ok(Err(error)) => Err(format!("setup account registry: {error}")),
        Err(_) => Err("setup account registry thread panicked".into()),
    }
}

/// Directory the machine trees' absolute paths are below.
const MACHINE_BASE: &str = "/";

/// Create `path` with `mode` when absent; an existing directory gets `mode`
/// too, since root is its only writer. # C: O(1) syscalls
fn directory(path: &Path, mode: u32) -> Result<(), String> {
    if let Some(parent) = path.parent() { fs::create_dir_all(parent).map_err(|error| format!("{}: {error}", parent.display()))?; }
    match fs::DirBuilder::new().mode(mode).create(path) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists && path.is_dir() => {}
        Err(error) => return Err(format!("{}: {error}", path.display())),
    }
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).map_err(|error| format!("{}: {error}", path.display()))
}
