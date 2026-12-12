use super::*;
use tail::{Keyboard, Legacy};

#[test]
fn keyboard_dc_and_legacy_routes_have_disjoint_claims() {
    for ordinal in 0x1000..0x2000 {
        let keyboard = Keyboard::decode(ordinal).is_some();
        let legacy = Legacy::decode(ordinal).is_some();
        let dc = crate::nt_dc_raw::route(ordinal, &[0; MAX_ARGS], |_| 1).is_some();
        let claims = u8::from(keyboard) + u8::from(legacy) + u8::from(dc);
        assert!(claims <= 1, "duplicate route for {ordinal:#x}");
        if claims != 0 {
            assert!(crate::hosted_contracts::nt_wine_raw_args_contract::argument_count(ordinal).is_some(),
                "missing raw argument count for {ordinal:#x}");
        }
    }
}

#[test]
fn keyboard_state_calls_have_one_argument_and_the_expected_operation() {
    for (ordinal, operation) in [
        (0x13d0, Keyboard::GetAsyncKeyState),
        (0x1410, Keyboard::GetKeyState),
        (0x1414, Keyboard::GetKeyboardState),
        (0x1565, Keyboard::SetKeyboardState),
    ] {
        assert_eq!(Keyboard::decode(ordinal), Some(operation));
        assert_eq!(crate::hosted_contracts::nt_wine_raw_args_contract::argument_count(ordinal), Some(1));
        assert_eq!(Keyboard::decode(ordinal | (1 << 32)), None);
    }
}

#[test]
fn legacy_operations_decode_the_shipped_ordinals() {
    for (ordinal, operation) in [
        (0x138b, Legacy::DispatchMessage),
        (0x15d8, Legacy::TranslateMessage),
        (0x14b5, Legacy::MessageCall),
        (0x13d9, Legacy::GetClassName),
        (0x13d8, Legacy::GetClassInfoEx),
        (0x14eb, Legacy::RegisterClassExWOW),
        (0x136b, Legacy::CreateWindowEx),
        (0x15df, Legacy::UnregisterClass),
        (0x1507, Legacy::RegisterWindowMessage),
        (0x14c2, Legacy::OpenClipboard),
        (0x1351, Legacy::CloseClipboard),
        (0x14d0, Legacy::PostMessage),
        (0x1384, Legacy::DestroyWindow),
        (0x14ca, Legacy::PeekMessage),
        (0x141b, Legacy::GetMessage),
        (0x15bd, Legacy::ShowWindow),
        (0x15a6, Legacy::SetWindowPlacement),
        (0x1463, Legacy::GetWindowPlacement),
        (0x15a7, Legacy::SetWindowPos),
        (0x14ba, Legacy::MoveWindow),
        (0x1327, Legacy::BeginPaint),
        (0x13bc, Legacy::EndPaint),
        (0x1532, Legacy::SetActiveWindow),
        (0x1557, Legacy::SetFocus),
        (0x1366, Legacy::CreateMenu),
        (0x1368, Legacy::CreatePopupMenu),
        (0x139b, Legacy::DrawMenuBar),
        (0x139c, Legacy::DrawMenuBarTemp),
        (0x1378, Legacy::DeleteMenu),
        (0x151d, Legacy::RemoveMenu),
        (0x1382, Legacy::DestroyMenu),
        (0x1347, Legacy::CheckMenuItem),
        (0x13a7, Legacy::EnableMenuItem),
        (0x1569, Legacy::SetMenu),
        (0x15d0, Legacy::ThunkedMenuItemInfo),
        (0x141a, Legacy::GetMenuItemRect),
        (0x1418, Legacy::GetMenuBarInfo),
        (0x144b, Legacy::GetSystemDpiForProcess),
        (0x147a, Legacy::InitializeClientPfnArrays),
    ] {
        assert_eq!(Legacy::decode(ordinal), Some(operation));
        assert_eq!(Legacy::decode(ordinal | (1 << 32)), None);
    }
    for ordinal in [0x131b, u64::MAX] { assert_eq!(Legacy::decode(ordinal), None); }
}

/// The defect this chain replaces: a family bound by the tagged entry and
/// absent from the raw entry answered every hosted routing test and refused
/// every real call. With one chain the equivalent defect is a family missing
/// from `ORDER`, so that is what this asserts.
#[test]
fn order_walks_every_family_exactly_once() {
    for family in ALL { assert_eq!(walked(*family), 1, "family not walked exactly once: {family:?}"); }
    assert_eq!(ORDER.len(), ALL.len());
}

#[test]
fn all_lists_no_family_twice() {
    for (index, family) in ALL.iter().enumerate() {
        assert!(!ALL[..index].contains(family), "duplicate family in ALL: {family:?}");
    }
}

/// The twelve families the raw entry had no binding for. Pinned by name so a
/// future edit that drops one from the walk fails here rather than in a boot.
#[test]
fn the_families_the_raw_entry_refused_are_walked() {
    for family in [Family::InputRaw, Family::KeyboardRaw, Family::RawInputRaw, Family::ClipboardRaw,
                   Family::AtomRaw, Family::HookRaw, Family::StationRaw, Family::WindowRaw,
                   Family::CursorIconRaw, Family::Drag, Family::DrawIcon, Family::FontFamily] {
        assert_eq!(walked(family), 1, "family missing from the chain: {family:?}");
    }
}

/// NtUserSetCapture, NtUserGetThreadState and NtUserGetKeyboardLayout are the
/// three calls a click and a keystroke reach first; the raw entry refused all
/// three because their families were bound only by the tagged entry.
#[test]
fn the_click_and_keystroke_families_are_walked() {
    assert_eq!(walked(Family::InputRaw), 1);
    assert_eq!(walked(Family::KeyboardRaw), 1);
}

#[test]
fn the_normalized_array_covers_the_widest_admitted_call() {
    // NtUserCreateWindowEx carries seventeen Windows arguments.
    assert_eq!(MAX_ARGS, 17);
}
