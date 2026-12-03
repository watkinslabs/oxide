//! Session bootstrap: the setup that runs before a parentless launch.
//!
//! A process started without a Windows parent first runs the shipped
//! `wineboot.exe --init` with `WINEBOOTSTRAPMODE=1` and waits for it, then
//! builds its own environment from the registry that setup wrote (`31ab§3`).
//! Setup runs once per object-server generation: the launch that creates the
//! boot event (`boot_event`) runs it; a launch that finds the event waits on
//! it. The `wine.inf` install is machine scope: `wineboot.exe` decides
//! it from the machine configuration directory's `.update-timestamp`, which an
//! account cannot open for writing, so a session setup only writes the
//! account's volatile state and the launcher holds no install decision.
//! Machine setup (`machine_setup`) runs the same setup launch as root.

use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

/// Image name of the prefix setup in the DLL catalog.
pub const WINEBOOT_IMAGE: &str = "wineboot.exe";
/// Windows path and command line the setup process receives.
pub const WINEBOOT_WINDOWS_PATH: &str = r"C:\windows\system32\wineboot.exe";
pub const WINEBOOT_COMMAND_LINE: &str = r#""C:\windows\system32\wineboot.exe" --init"#;
/// Variable telling the setup process it runs as the prefix bootstrap.
pub const BOOTSTRAP_MODE: &str = "WINEBOOTSTRAPMODE";
/// Launcher mode that runs the setup process itself, without a bootstrap.
pub const BOOT_FLAG: &str = "--boot";
/// Bound on waiting for setup; past it the launch proceeds without it.
pub const SETUP_WAIT: Duration = Duration::from_secs(5 * 60);
const POLL: Duration = Duration::from_millis(20);
/// Launch inputs after the image, Windows path and command line.
const SESSION_INPUTS: usize = 8;

/// A launch binds the desktop bridge unless it is a setup process started
/// with no display: setup of a machine with no session yet runs without a
/// desktop, as the installer does under the null display driver. A
/// parentless application launch always needs one. # C: O(1)
pub const fn binds_desktop(setup: bool, display: bool) -> bool { display || !setup }

/// Only a setup that exited with success completed: machine setup exports
/// nothing from a failed or interrupted one. # C: O(1)
pub const fn setup_completed(outcome: &SetupOutcome) -> bool { matches!(outcome, SetupOutcome::Exited(Some(0))) }

/// How the setup process ended.
#[derive(Debug, Eq, PartialEq)]
pub enum SetupOutcome { Exited(Option<i32>), TimedOut, SpawnFailed(io::ErrorKind) }

/// The setup launch's arguments: the parentless launch's own arguments with
/// the image, Windows path and command line replaced by the setup process's.
/// # C: O(args)
pub fn setup_arguments(launch: &[OsString]) -> Option<Vec<OsString>> { setup_command(launch.get(3..)?) }

/// Setup launch for one set of session inputs: architecture, configuration
/// directory, runtime, DLL catalog (which holds the setup image), Unix
/// library directory, NLS file, registry socket and database. # C: O(args)
pub fn setup_command(session: &[OsString]) -> Option<Vec<OsString>> {
    if session.len() != SESSION_INPUTS { return None; }
    let catalog = PathBuf::from(&session[3]);
    let mut args = Vec::with_capacity(session.len() + 4);
    args.push(OsString::from(BOOT_FLAG));
    args.push(catalog.join(WINEBOOT_IMAGE).into_os_string());
    args.push(OsString::from(WINEBOOT_WINDOWS_PATH));
    args.push(OsString::from(WINEBOOT_COMMAND_LINE));
    args.extend(session.iter().cloned());
    Some(args)
}

/// Run the setup process and wait up to `wait` for it, or until it exits
/// when `wait` is `None`. A setup still running at the bound is left running.
/// # C: O(setup runtime)
pub fn run_setup(launcher: &Path, args: &[OsString], wait: Option<Duration>) -> SetupOutcome {
    let mut child = match Command::new(launcher).args(args).env(BOOTSTRAP_MODE, "1").spawn() {
        Ok(child) => child,
        Err(error) => return SetupOutcome::SpawnFailed(error.kind()),
    };
    let deadline = wait.map(|wait| Instant::now() + wait);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return SetupOutcome::Exited(status.code()),
            Ok(None) if deadline.is_some_and(|deadline| Instant::now() >= deadline) => return SetupOutcome::TimedOut,
            Ok(None) => std::thread::sleep(POLL),
            Err(error) => return SetupOutcome::SpawnFailed(error.kind()),
        }
    }
}

#[cfg(test)]
#[path = "tests/bootstrap.rs"]
mod tests;
