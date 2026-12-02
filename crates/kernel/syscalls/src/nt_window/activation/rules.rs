//! Activation record rules with no host: the foreground flag and what a
//! committed SetWindowPos owes activation.
use ipc::win32_window::styles::{WS_CHILD, WS_MINIMIZE, WS_POPUP};

/// Make process `index` the foreground one (`None`: no process, the
/// desktop). `flags` are the processes' foreground flags in order.
/// # C: O(processes)
pub(crate) fn set_foreground<'a>(flags: impl Iterator<Item = &'a mut bool>, index: Option<usize>) {
    for (position, flag) in flags.enumerate() { *flag = Some(position) == index; }
}

/// What a committed SetWindowPos owes activation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PositionActivation { Nothing, ChildActivate, Foreground }

pub(crate) const SWP_NOACTIVATE: u32 = 0x0010;
pub(crate) const SWP_HIDEWINDOW: u32 = 0x0080;
pub(crate) const WM_CHILDACTIVATE: u32 = 0x0022;

/// A position without SWP_NOACTIVATE or SWP_HIDEWINDOW sends a pure child
/// WM_CHILDACTIVATE and makes any other unminimized window the foreground
/// one, after the commit. `style` is read after the commit. # C: O(1)
pub(crate) const fn position_activation(flags: u32, style: u32) -> PositionActivation {
    if flags & (SWP_NOACTIVATE | SWP_HIDEWINDOW) != 0 { return PositionActivation::Nothing; }
    if style & (WS_CHILD | WS_POPUP) == WS_CHILD { return PositionActivation::ChildActivate; }
    if style & WS_MINIMIZE != 0 { return PositionActivation::Nothing; }
    PositionActivation::Foreground
}

