use super::rules::*;
use ipc::win32_window::styles::{WS_CHILD, WS_MINIMIZE, WS_POPUP};

#[test]
fn one_process_holds_the_foreground_and_the_desktop_none() {
    let mut flags = [true, false, false];
    set_foreground(flags.iter_mut(), Some(2));
    assert_eq!(flags, [false, false, true]);
    set_foreground(flags.iter_mut(), Some(2));
    assert_eq!(flags, [false, false, true]);
    set_foreground(flags.iter_mut(), None);
    assert_eq!(flags, [false, false, false], "the desktop as foreground leaves no process foreground");
}

#[test]
fn a_committed_position_activates_by_style_and_flags() {
    assert_eq!(position_activation(0, WS_CHILD), PositionActivation::ChildActivate);
    assert_eq!(position_activation(0, WS_CHILD | WS_MINIMIZE), PositionActivation::ChildActivate);
    assert_eq!(position_activation(0, WS_CHILD | WS_POPUP), PositionActivation::Foreground);
    assert_eq!(position_activation(0, 0), PositionActivation::Foreground);
    assert_eq!(position_activation(0, WS_MINIMIZE), PositionActivation::Nothing);
    assert_eq!(position_activation(SWP_NOACTIVATE, 0), PositionActivation::Nothing);
    assert_eq!(position_activation(SWP_HIDEWINDOW, WS_CHILD), PositionActivation::Nothing);
}
