//! Session bootstrap: the prefix setup that runs before a parentless launch.
//!
//! A process started without a Windows parent first runs the shipped
//! `wineboot.exe --init` with `WINEBOOTSTRAPMODE=1` and waits for it, then
//! builds its own environment from the registry that setup wrote (`31ab§3`).
//! Setup runs once per session: the first launcher takes the session lock,
//! runs it and records completion; concurrent launchers wait on the lock and
//! then skip. Whether the prefix-wide install (`wine.inf`) is due is decided
//! by `wineboot.exe` itself from the prefix's update timestamp.

use std::ffi::OsString;
use std::fs::{File, OpenOptions};
use std::io;
use std::os::unix::io::AsRawFd;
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
/// Session lock and completion record, beside the session's registry socket.
pub const LOCK_NAME: &str = "wineboot.lock";
pub const DONE_NAME: &str = "wineboot.done";
/// Bound on waiting for setup; past it the launch proceeds without it.
pub const SETUP_WAIT: Duration = Duration::from_secs(5 * 60);
const POLL: Duration = Duration::from_millis(20);

/// What a parentless launch does before its own handoff.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Step { RunSetup, AlreadyBooted }

/// Setup runs unless this session already completed it. # C: O(1)
/// Only a setup that completed records the session: a failed or interrupted
/// setup leaves the prefix unchanged, so the next launch runs it again.
pub const fn records_session(outcome: &SetupOutcome) -> bool { matches!(outcome, SetupOutcome::Exited(Some(0))) }

pub const fn decide(done: bool) -> Step { if done { Step::AlreadyBooted } else { Step::RunSetup } }

/// How the setup process ended.
#[derive(Debug, Eq, PartialEq)]
pub enum SetupOutcome { Exited(Option<i32>), TimedOut, SpawnFailed(io::ErrorKind) }

/// Exclusive hold on one session's bootstrap.
pub struct SessionBoot { _lock: File, done: PathBuf }

impl SessionBoot {
    /// Block until this launcher owns the session bootstrap. `session` is
    /// the private per-session runtime directory. # C: O(1) + lock wait
    pub fn acquire(session: &Path) -> io::Result<Self> {
        let lock = OpenOptions::new().read(true).write(true).create(true).open(session.join(LOCK_NAME))?;
        loop {
            // SAFETY: flock on the descriptor of the live lock file this value owns.
            if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) } == 0 { break; }
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted { return Err(error); }
        }
        Ok(Self { _lock: lock, done: session.join(DONE_NAME) })
    }

    /// # C: O(1)
    pub fn step(&self) -> Step { decide(self.done.exists()) }

    /// Record that setup completed for this session. # C: O(1)
    pub fn mark_done(&self) -> io::Result<()> { File::create(&self.done).map(drop) }
}

/// The setup launch's arguments: the parentless launch's own arguments with
/// the image, Windows path and command line replaced by the setup process's.
/// `launch[6]` is the DLL catalog that holds the setup image. # C: O(args)
pub fn setup_arguments(launch: &[OsString]) -> Option<Vec<OsString>> {
    let catalog = PathBuf::from(launch.get(6)?);
    let mut args = Vec::with_capacity(launch.len() + 1);
    args.push(OsString::from(BOOT_FLAG));
    args.push(catalog.join(WINEBOOT_IMAGE).into_os_string());
    args.push(OsString::from(WINEBOOT_WINDOWS_PATH));
    args.push(OsString::from(WINEBOOT_COMMAND_LINE));
    args.extend(launch.get(3..)?.iter().cloned());
    Some(args)
}

/// Run the setup process and wait up to `wait` for it. A setup still running
/// at the bound is left running. # C: O(setup runtime)
pub fn run_setup(launcher: &Path, args: &[OsString], wait: Duration) -> SetupOutcome {
    let mut child = match Command::new(launcher).args(args).env(BOOTSTRAP_MODE, "1").spawn() {
        Ok(child) => child,
        Err(error) => return SetupOutcome::SpawnFailed(error.kind()),
    };
    let deadline = Instant::now() + wait;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return SetupOutcome::Exited(status.code()),
            Ok(None) if Instant::now() >= deadline => return SetupOutcome::TimedOut,
            Ok(None) => std::thread::sleep(POLL),
            Err(error) => return SetupOutcome::SpawnFailed(error.kind()),
        }
    }
}

#[cfg(test)]
#[path = "tests/bootstrap.rs"]
mod tests;
