//! Effective-child classification of a creation `hMenu` word.
use super::*;
use ipc::win32_window::styles::{WS_CHILD, WS_POPUP};

#[test]
fn popup_wins_over_child_and_a_child_menu_word_is_a_control_id() {
    assert!(is_effective_child(WS_CHILD));
    assert!(!is_effective_child(WS_CHILD | WS_POPUP));
    assert!(!is_effective_child(0));
    assert_eq!(classify_create_menu(WS_CHILD, u64::MAX), CreateMenuValue::ChildControlId(u64::MAX));
    assert_eq!(classify_create_menu(WS_CHILD | WS_POPUP, u64::MAX), CreateMenuValue::MenuHandle(u64::MAX));
    assert_eq!(classify_create_menu(0, u64::MAX), CreateMenuValue::MenuHandle(u64::MAX));
    // A zero word is neither, whatever the style.
    assert_eq!(classify_create_menu(WS_CHILD, 0), CreateMenuValue::None);
    assert_eq!(classify_create_menu(0, 0), CreateMenuValue::None);
}

#[test]
fn hwnd_message_makes_a_message_only_window_whatever_the_style() {
    assert_eq!(classify_parent(0, HWND_MESSAGE, None), CreateParent::MessageOnly);
    assert_eq!(classify_parent(0x4000_0000, HWND_MESSAGE, Some(0x10)), CreateParent::MessageOnly);
}

#[test]
fn a_child_of_the_message_root_is_message_only_and_other_parents_keep_their_meaning() {
    const ROOT: u64 = 0x12;
    assert_eq!(classify_parent(0x4000_0000, ROOT, Some(ROOT)), CreateParent::MessageOnly);
    assert_eq!(classify_parent(0x4000_0000, 0x100005, Some(ROOT)), CreateParent::Child(0x100005));
    assert_eq!(classify_parent(0, 0x100005, Some(ROOT)), CreateParent::TopLevel { owner: 0x100005 });
    assert_eq!(classify_parent(0, 0, None), CreateParent::TopLevel { owner: 0 });
}

#[test]
fn a_child_naming_no_parent_has_no_placement() {
    assert_eq!(classify_parent(WS_CHILD, 0, None), CreateParent::ChildWithoutParent);
    assert_eq!(classify_parent(WS_CHILD, 0, Some(0x12)), CreateParent::ChildWithoutParent);
    // POPUP wins: an owned top level needs no parent.
    assert_eq!(classify_parent(WS_CHILD | WS_POPUP, 0, None), CreateParent::TopLevel { owner: 0 });
    // HWND_MESSAGE is decided first.
    assert_eq!(classify_parent(WS_CHILD, HWND_MESSAGE, None), CreateParent::MessageOnly);
}
