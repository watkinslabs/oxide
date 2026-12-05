//! `windows-desktop`: the display owner of the session's Windows desktop
//! (`31e§6`), started with the account's graphical session by its user
//! service. It binds one compositor bridge to the session desktop, which
//! every NT process of the session joins, and lives as long as the bridge.

use std::process::ExitCode;

fn main() -> ExitCode {
    let mut session = match windows_runtime::desktop_bridge::start() {
        Ok(session) => session,
        Err(error) => { eprintln!("windows-desktop: desktop bridge: {error}"); return ExitCode::from(1); }
    };
    // The service manager restarts the owner when its display goes away.
    eprintln!("windows-desktop: {}", session.wait());
    ExitCode::from(1)
}
