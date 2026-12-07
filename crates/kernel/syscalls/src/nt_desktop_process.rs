//! Desktop-process policy (`31fl§6`): what is started for a desktop with no
//! window, how long its requester waits, the close grace once only the
//! desktop process remains, and the desktop window procedure's answers.
//! Ungated so each value is answerable by a hosted test; the launch, wait and
//! close mechanics live with the process-creation and window owners.

/// NT image name of the desktop process.
pub(crate) const IMAGE_NAME: &str = "\\??\\C:\\windows\\system32\\explorer.exe";
/// Command line the desktop process is started with.
pub(crate) const COMMAND_LINE: &str = "\"C:\\windows\\system32\\explorer.exe\" /desktop";
/// Current directory the desktop process starts in.
pub(crate) const SYSTEM_DIRECTORY: &str = "C:\\windows\\system32\\";
/// Bound on the requester's wait for the started process to go input-idle.
pub(crate) const INPUT_IDLE_TIMEOUT_MS: u32 = 10_000;
/// Grace between the desktop process becoming the only attached process and
/// the desktop being closed under it; an attachment in between cancels it.
pub(crate) const CLOSE_GRACE_NS: u64 = 1_000_000_000;
/// Slice a requester sleeps while another thread is still creating the
/// desktop process, before it can wait on that process itself.
pub(crate) const STARTING_POLL_NS: u64 = 10_000_000;

pub(crate) const WM_NCCREATE: u32 = 0x0081;
pub(crate) const WM_NCCALCSIZE: u32 = 0x0083;

/// What the desktop window procedure answers for one message.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum DesktopProcAnswer { Value(u64), Default }

/// The desktop window procedure under a host-managed display: creation with
/// a display GUID is refused for a window that has a parent, every other
/// creation admitted; no non-client area; everything else, the
/// application-range messages included, is the default procedure. # C: O(1)
pub(crate) const fn desktop_proc_answer(message: u32, has_create_params: bool, has_parent: bool) -> DesktopProcAnswer {
    match message {
        WM_NCCREATE => DesktopProcAnswer::Value(if has_create_params && has_parent { 0 } else { 1 }),
        WM_NCCALCSIZE => DesktopProcAnswer::Value(0),
        _ => DesktopProcAnswer::Default,
    }
}

#[cfg(test)]
#[path = "tests/nt_desktop_process.rs"]
mod tests;
