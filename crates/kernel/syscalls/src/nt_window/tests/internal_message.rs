use super::*;

#[test]
fn each_internal_message_selects_the_owner_of_its_work() {
    assert_eq!(classify(WM_WINE_DESTROYWINDOW, 0, 0), Internal::Destroy);
    assert_eq!(classify(WM_WINE_SETWINDOWPOS, 0, 0x1000), Internal::SetWindowPos);
    assert_eq!(classify(WM_WINE_SHOWWINDOW, 5, 0), Internal::Show { command: 5 });
    assert_eq!(classify(WM_WINE_SETPARENT, 0x20, 0), Internal::SetParent { parent: 0x20 });
    assert_eq!(classify(WM_WINE_SETSTYLE, 0x1000_0000, 0x0800_0000), Internal::SetStyle { set: 0x1000_0000, clear: 0x0800_0000 });
    assert_eq!(classify(WM_WINE_SETACTIVEWINDOW, 0x30, 7), Internal::SetActiveWindow { window: 0x30 });
    assert_eq!(classify(WM_WINE_KEYBOARD_LL_HOOK, 0x100, 0x2000), Internal::LowLevelHook);
    assert_eq!(classify(WM_WINE_MOUSE_LL_HOOK, 0x200, 0x2000), Internal::LowLevelHook);
    assert_eq!(classify(WM_WINE_IME_NOTIFY, 1, 2), Internal::ImeNotify);
    assert_eq!(classify(WM_WINE_TRACKMOUSEEVENT, 3, 400), Internal::TrackMouseEvent { flags: 3, hover: 400 });
    assert_eq!(classify(WM_WINE_UPDATEWINDOWSTATE, 0, 0), Internal::UpdateWindowState);
}

#[test]
fn set_window_long_unpacks_a_signed_offset_and_the_width() {
    // MAKEWPARAM(offset, size): GWLP_WNDPROC is -4, a pointer is 8 bytes wide.
    let wparam = u64::from((8u32 << 16) | u32::from((-4i16) as u16));
    assert_eq!(classify(WM_WINE_SETWINDOWLONG, wparam, 0x1234), Internal::SetWindowLong { offset: -4, width: 8 });
    assert_eq!(classify(WM_WINE_SETWINDOWLONG, (4 << 16) | 0x10, 0), Internal::SetWindowLong { offset: 0x10, width: 4 });
}

#[test]
fn work_with_no_owner_behind_the_display_has_the_reference_answer() {
    assert_eq!(classify(WM_WINE_WINDOW_STATE_CHANGED, 0, 0), Internal::Answer(0));
    assert_eq!(classify(WM_WINE_SETPIXELFORMAT, 1, 0), Internal::Answer(0));
    assert_eq!(classify(WM_WINE_CLIPCURSOR, 0, 0), Internal::Answer(1));
    assert_eq!(classify(WM_WINE_SETCURSOR, 0, 0), Internal::Answer(0));
    assert_eq!(classify(WM_WINE_FIRST_DRIVER_MSG + 2, 0, 0), Internal::Answer(0));
    assert_eq!(classify(WM_WINE_LAST_DRIVER_MSG - 1, 0, 0), Internal::Answer(0));
    assert_eq!(classify(0x8000_0fff, 0, 0), Internal::Answer(0), "unknown internal message");
}

#[test]
fn the_desktop_refuses_only_geometry_visibility_tree_and_style_work() {
    for kind in [Internal::SetWindowPos, Internal::Show { command: 1 }, Internal::SetParent { parent: 0 }, Internal::SetStyle { set: 0, clear: 0 }] {
        assert!(desktop_refuses(kind), "{kind:?}");
    }
    for kind in [Internal::Destroy, Internal::SetWindowLong { offset: 0, width: 8 }, Internal::SetActiveWindow { window: 0 }, Internal::UpdateWindowState] {
        assert!(!desktop_refuses(kind), "{kind:?}");
    }
}

#[test]
fn the_display_focus_is_a_driver_message_carrying_gain_or_loss() {
    assert_eq!(classify(WM_WINE_DISPLAY_FOCUS, 1, 0), Internal::DisplayFocus { focused: true });
    assert_eq!(classify(WM_WINE_DISPLAY_FOCUS, 0, 0), Internal::DisplayFocus { focused: false });
    assert!((WM_WINE_FIRST_DRIVER_MSG..=WM_WINE_LAST_DRIVER_MSG).contains(&WM_WINE_DISPLAY_FOCUS));
    assert!(!desktop_refuses(Internal::DisplayFocus { focused: true }));
}

#[test]
fn ime_notify_goes_to_the_default_ime_window_unless_absent_or_the_parent() {
    assert_eq!(ime_notify_target(0, 5), None);
    assert_eq!(ime_notify_target(5, 5), None);
    assert_eq!(ime_notify_target(9, 5), Some(9));
}

#[test]
fn records_decode_in_the_64_bit_client_layout() {
    let mut pos = [0u8; WINDOWPOS_BYTES];
    pos[..8].copy_from_slice(&7u64.to_le_bytes());
    pos[8..16].copy_from_slice(&1u64.to_le_bytes());
    pos[16..20].copy_from_slice(&(-3i32).to_le_bytes());
    pos[20..24].copy_from_slice(&4u32.to_le_bytes());
    pos[24..28].copy_from_slice(&100u32.to_le_bytes());
    pos[28..32].copy_from_slice(&50u32.to_le_bytes());
    pos[32..36].copy_from_slice(&0x14u32.to_le_bytes());
    assert_eq!(windowpos_args(&pos), [7, 1, u64::from((-3i32) as u32), 4, 100, 50, 0x14]);
    let mut extra = [0u8; HOOK_EXTRA_BYTES];
    extra[..8].copy_from_slice(&0x55u64.to_le_bytes());
    extra[8..].copy_from_slice(&0x7000u64.to_le_bytes());
    assert_eq!(hook_extra(&extra), (0x55, 0x7000));
}

#[test]
fn the_display_configure_is_the_first_driver_message_and_a_windowpos_round_trips() {
    assert_eq!(classify(WM_WINE_DISPLAY_CONFIGURE, 0, 0), Internal::DisplayConfigure);
    assert!(!desktop_refuses(Internal::DisplayConfigure));
    let args = [0x1_0000_0042, 1, (-5i32) as u32 as u64, 7, 300, 200, 0x4014];
    assert_eq!(windowpos_args(&windowpos_bytes(&args)), args);
    assert_eq!(&windowpos_bytes(&args)[16..20], &(-5i32).to_le_bytes());
}

#[test]
fn a_forwarded_set_window_long_round_trips_through_its_receiver_decode() {
    // The receiving thread decodes exactly what the forwarding thread encoded.
    for (offset, width) in [(-16, 4), (-21, 8), (0, 8), (24, 2), (32767, 4), (-32767, 8)] {
        let wparam = set_window_long_wparam(offset, width).unwrap();
        assert_eq!(classify(WM_WINE_SETWINDOWLONG, wparam, 0), Internal::SetWindowLong { offset, width });
    }
    assert_eq!(set_window_long_wparam(32768, 4), None);
    assert_eq!(set_window_long_wparam(-32768, 4), None);
}
