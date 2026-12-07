//! `windows-desktop`: the display owner of the session's Windows desktop
//! (`31e§6`), started with the account's graphical session by its user
//! service. It binds one compositor bridge to the session desktop, which
//! every NT process of the session joins, and lives as long as the bridge.
//! The unit is `Type=notify`: readiness is the bind, so a start ordered after
//! the unit finds the desktop's display rather than none.

use std::process::ExitCode;
use windows_runtime::service_ready;

fn main() -> ExitCode {
    // Read before the bridge starts: only this process reports readiness.
    let notify = std::env::var(service_ready::NOTIFY_SOCKET).ok();
    // SAFETY: main runs on the only thread before any thread or child exists,
    // so no concurrent environment reader sees NOTIFY_SOCKET removed.
    unsafe { std::env::remove_var(service_ready::NOTIFY_SOCKET); }
    let mut session = match windows_runtime::desktop_bridge::start() {
        Ok(session) => session,
        Err(error) => { eprintln!("windows-desktop: desktop bridge: {error}"); return ExitCode::from(1); }
    };
    if let Err(error) = service_ready::notify_ready(notify.as_deref()) {
        eprintln!("windows-desktop: {}: {error}", service_ready::NOTIFY_SOCKET); return ExitCode::from(1);
    }
    // The service manager restarts the owner when its display goes away.
    eprintln!("windows-desktop: {}", session.wait());
    ExitCode::from(1)
}
