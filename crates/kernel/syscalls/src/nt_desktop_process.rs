//! Desktop-process policy (`31fl§6`): the close grace once only the desktop
//! process remains, and the desktop window procedure's answers. Ungated so
//! each value is answerable by a hosted test; the close mechanics live with
//! the window owner.

/// Grace between the desktop process becoming the only attached process and
/// the desktop being closed under it; an attachment in between cancels it.
pub(crate) const CLOSE_GRACE_NS: u64 = 1_000_000_000;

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
