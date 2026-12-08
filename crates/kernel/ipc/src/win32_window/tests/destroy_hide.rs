use super::*;

const WS_POPUP: u32 = 0x8000_0000;

#[test]
fn a_hidden_window_is_destroyed_without_a_hiding_step() {
    assert_eq!(destroy_hide(WS_CHILD), DestroyHide::None);
    assert_eq!(destroy_hide(0), DestroyHide::None);
}

/// Only a child hears WM_SHOWWINDOW on destruction.
#[test]
fn a_visible_child_is_hidden_as_show_window_hides() {
    assert_eq!(destroy_hide(WS_CHILD | WS_VISIBLE), DestroyHide::Show(SW_HIDE));
}

#[test]
fn a_visible_top_level_is_hidden_by_a_position_change_without_activation() {
    assert_eq!(destroy_hide(WS_VISIBLE), DestroyHide::Position(0x97));
    assert_eq!(destroy_hide(WS_POPUP | WS_VISIBLE), DestroyHide::Position(0x97));
}
