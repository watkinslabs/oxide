//! Windows system layout (`31e§4`): the one definition of where the NT
//! personality's files live. Kernel, image staging, registry service and
//! setup read these names; none keeps a copy.
//!
//! | Name | Role |
//! |---|---|
//! | `DOS_ROOT` | one directory entry per DOS drive letter (`31x`) |
//! | `SYSTEM32` | `C:\windows\system32`: the exe door maps `ntdll.dll` from here |
//! | `RUNTIME_ROOT` | the Wine runtime install (profile link) |
//! | `PE_MODULE_DIR` / `UNIXLIB_DIR` | Wine's PE modules / its Unix-side libraries |
//! | `NT_HOST` | the native side entered before `LdrInitializeThunk` |
//! | `MACHINE_*` / `SETUP_SOCKET` | machine configuration and registry endpoints (`31ac§3`) |
#![no_std]

/// Expand to the literal a layout path is built from, so every derived
/// constant is a compile-time `concat!` of one spelling.
macro_rules! dos_root { () => { "/windows" } }
macro_rules! runtime_root { () => { "/usr/local/lib/oxide/windows" } }
macro_rules! data_root { () => { "/usr/local/share/oxide/windows" } }
macro_rules! machine_dir { () => { "/var/lib/oxide/windows" } }
macro_rules! machine_run { () => { "/run/oxide/windows" } }

/// VFS directory holding one entry per DOS drive letter.
pub const DOS_ROOT: &str = dos_root!();
/// Drive `C:`, the system drive.
pub const DOS_DRIVE_C: &str = concat!(dos_root!(), "/c");
/// `C:\windows`.
pub const SYSTEM_ROOT: &str = concat!(dos_root!(), "/c/windows");
/// `C:\windows\system32`, the system folder.
pub const SYSTEM32: &str = concat!(dos_root!(), "/c/windows/system32");
/// DOS spelling of the system folder, trailing separator included.
pub const SYSTEM32_DOS_PREFIX: &str = "C:\\windows\\system32\\";
/// `C:\Program Files` and `C:\Program Files (x86)`, the per-machine install
/// folders.
pub const PROGRAM_FILES: &str = concat!(dos_root!(), "/c/Program Files");
pub const PROGRAM_FILES_X86: &str = concat!(dos_root!(), "/c/Program Files (x86)");
/// Machine trees whose folders Administrators may add to (`31x§2`): the
/// system folder and both per-machine install folders.
pub const ADMINISTRATOR_TREES: [&str; 3] = [SYSTEM_ROOT, PROGRAM_FILES, PROGRAM_FILES_X86];
/// Machine folders Administrators may add to without the grant reaching
/// below them: the system drive's root (an administrative install's target
/// folder sits there), whose profile and data trees keep their own owners.
pub const ADMINISTRATOR_FOLDERS: [&str; 1] = [DOS_DRIVE_C];
/// Drive `Z:`, linked to the Unix root.
pub const DOS_DRIVE_Z: &str = concat!(dos_root!(), "/z");

/// Runtime module every NT process enters through.
pub const RUNTIME_MODULE: &str = "ntdll.dll";
/// Module whose `.apiset` section is the process API-set namespace.
pub const SCHEMA_MODULE: &str = "apisetschema.dll";

/// Wine runtime install root (a link to the selected build profile).
pub const RUNTIME_ROOT: &str = runtime_root!();
/// Wine's PE modules.
pub const PE_MODULE_DIR: &str = concat!(runtime_root!(), "/x86_64-windows");
/// Wine's Unix-side libraries.
pub const UNIXLIB_DIR: &str = concat!(runtime_root!(), "/x86_64-unix");
/// Unix library the native side attaches first.
pub const UNIXLIB_ENTRY: &str = concat!(runtime_root!(), "/x86_64-unix/win32u.so");
/// Native side of every NT process, entered before the runtime module.
pub const NT_HOST: &str = "/usr/local/lib/oxide/nt-host";
/// Runtime data directory: `nls/` and the setup script.
pub const DATA_DIR: &str = data_root!();
/// Prefix setup script the installer reads.
pub const SETUP_INF: &str = concat!(data_root!(), "/wine.inf");
/// Module load orders the image's installed compatibility layers declare,
/// one `module=order` line each; machine setup writes them as the account
/// `DllOverrides` values (`31p§3`).
/// Image-owned, beside (not inside) the runtime package's data directory.
pub const DLL_OVERRIDES: &str = "/usr/local/share/oxide/windows-dll-overrides";
/// Profile entries shipped by applications, independent of machine setup.
pub const APP_PROFILE: &str = "/usr/local/share/oxide/windows-app-profile";
/// Locale catalog.
pub const NLS_FILE: &str = concat!(data_root!(), "/nls/locale.nls");

/// Machine configuration directory: machine hive, Default user hive,
/// installer record.
pub const MACHINE_CONFIG_DIR: &str = machine_dir!();
pub const MACHINE_DATABASE: &str = concat!(machine_dir!(), "/machine.db");
pub const DEFAULT_USER_HIVE: &str = concat!(machine_dir!(), "/default-user.hive");
/// Setup account's HKCU database, beside the machine hive.
pub const SETUP_DATABASE: &str = concat!(machine_dir!(), "/setup-user.db");
/// Machine registry endpoint every account's service forwards to.
pub const MACHINE_SOCKET: &str = concat!(machine_run!(), "/registry.sock");
/// Setup account's registry endpoint: the HKCU of uid 0.
pub const SETUP_SOCKET: &str = concat!(machine_run!(), "/setup/registry.sock");
/// Account registry endpoint below the account's runtime directory.
pub const ACCOUNT_RUNTIME_PARENT: &str = "/run/user";
pub const ACCOUNT_REGISTRY_SOCKET: &str = "oxide/registry.sock";

/// Host directories a Unix library's `DT_NEEDED` names are searched in,
/// after `UNIXLIB_DIR`.
pub const SYSTEM_LIBRARY_DIRS: [&str; 6] = ["/lib64", "/usr/lib64", "/lib", "/usr/lib", "/lib/x86_64-linux-gnu", "/usr/lib/x86_64-linux-gnu"];

/// Root account: its HKCU is the setup account's.
pub const ROOT_UID: u32 = 0;

/// Registry endpoint of the account `uid` (the token's user): the setup
/// endpoint for root, else the account service below its runtime directory.
/// Written into `out`; answers the length. # C: O(1)
pub fn account_registry_socket(uid: u32, out: &mut [u8; 64]) -> usize {
    if uid == ROOT_UID { return put(out, 0, SETUP_SOCKET.as_bytes()); }
    let mut at = put(out, 0, ACCOUNT_RUNTIME_PARENT.as_bytes());
    at = put(out, at, b"/");
    let mut digits = [0u8; 10];
    let mut n = uid;
    let mut len = 0;
    loop { digits[len] = b'0' + (n % 10) as u8; len += 1; n /= 10; if n == 0 { break; } }
    for index in (0..len).rev() { at = put(out, at, &digits[index..index + 1]); }
    at = put(out, at, b"/");
    put(out, at, ACCOUNT_REGISTRY_SOCKET.as_bytes())
}

fn put(out: &mut [u8; 64], at: usize, bytes: &[u8]) -> usize {
    out[at..at + bytes.len()].copy_from_slice(bytes);
    at + bytes.len()
}

#[cfg(test)]
mod tests;
