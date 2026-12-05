//! Machine setup (`31x§2`): root runs the shipped installer at every boot
//! against the machine configuration directory and machine hive, with the
//! setup account's own HKCU served beside it, then exports that HKCU as the
//! Default user hive (`31ac§3`). The installer is started by `execve(2)` of
//! the system folder's `wineboot.exe` (`31e§2`); whether the `wine.inf`
//! install runs is the installer's decision from `.update-timestamp`.
use std::ffi::OsString;
use std::path::PathBuf;
use std::process::Command;

/// Setup account's HKCU database, beside the machine hive.
pub const SETUP_DATABASE: &str = winlayout::SETUP_DATABASE;
/// Setup account's registry endpoint: root's account endpoint (`winlayout`).
pub const SETUP_SOCKET: &str = winlayout::SETUP_SOCKET;
pub const SETUP_SOCKET_DIR_MODE: u32 = 0o700;
/// The installer image and its arguments.
pub const WINEBOOT_IMAGE: &str = "wineboot.exe";
pub const WINEBOOT_ARGUMENTS: [&str; 1] = ["--init"];
/// Variable telling the installer it runs as the prefix bootstrap.
pub const BOOTSTRAP_MODE: &str = "WINEBOOTSTRAPMODE";
/// Account name when neither `USER` nor the password database names one.
const DEFAULT_USER: &str = "wine";

/// The installer's file in the system folder. # C: O(path)
pub fn installer_path() -> PathBuf { PathBuf::from(winlayout::SYSTEM32).join(WINEBOOT_IMAGE) }

/// The installer start: the image itself, `--init`, bootstrap mode, and the
/// account name the process publishes (and the Default profile is copied
/// from). # C: O(1)
pub fn installer_command(account: &str) -> Command {
    let mut command = Command::new(installer_path());
    command.args(WINEBOOT_ARGUMENTS).env(BOOTSTRAP_MODE, "1").env("USER", account);
    command
}

/// How the installer ended.
#[derive(Debug, Eq, PartialEq)]
pub enum SetupOutcome { Exited(Option<i32>), SpawnFailed(std::io::ErrorKind) }

/// Only an installer that exited with success completed: machine setup
/// exports nothing from a failed or interrupted one. # C: O(1)
pub const fn setup_completed(outcome: &SetupOutcome) -> bool { matches!(outcome, SetupOutcome::Exited(Some(0))) }

/// Run the installer to completion. # C: O(installer runtime)
pub fn run_installer(mut command: Command) -> SetupOutcome {
    match command.status() {
        Ok(status) => SetupOutcome::Exited(status.code()),
        Err(error) => SetupOutcome::SpawnFailed(error.kind()),
    }
}

/// Account name: `USER`, else the password database, else `wine`; any path
/// components stripped. # C: O(name)
pub fn account_name(user_env: Option<&str>) -> String {
    let name = user_env.map(str::to_owned).filter(|name| !name.is_empty()).or_else(password_name).unwrap_or_else(|| DEFAULT_USER.to_owned());
    let name = name.rsplit('/').next().unwrap_or(&name).to_owned();
    name.rsplit('\\').next().unwrap_or(&name).to_owned()
}

fn password_name() -> Option<String> {
    // SAFETY: getpwuid returns a pointer into libc's static passwd record or NULL; it is read once here.
    let entry = unsafe { libc::getpwuid(libc::getuid()) };
    if entry.is_null() { return None; }
    // SAFETY: a non-NULL passwd record carries a NUL-terminated pw_name valid until the next getpw* call.
    let name = unsafe { std::ffi::CStr::from_ptr((*entry).pw_name) };
    Some(name.to_string_lossy().into_owned())
}

/// The installer's arguments as the command carries them. # C: O(args)
pub fn installer_arguments(command: &Command) -> Vec<OsString> { command.get_args().map(OsString::from).collect() }

#[cfg(test)]
#[path = "tests/machine_setup.rs"]
mod tests;
