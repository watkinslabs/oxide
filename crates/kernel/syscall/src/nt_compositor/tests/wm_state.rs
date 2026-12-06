//! Window-manager state of a managed top level, by the reference X11 rules.
use super::*;
use super::wm_state::*;

const MONITOR: Monitor = Monitor { monitor: Rect { x: 0, y: 0, width: 1280, height: 800 }, workarea: Rect { x: 0, y: 32, width: 1280, height: 768 } };
const OVERLAPPED: u32 = 0x00cf_0000;
const POPUP: u32 = 0x8000_0000;

#[test]
fn a_screen_sized_popup_is_fullscreen_and_undecorated() {
    let full = Rect { x: 0, y: 0, width: 1280, height: 800 };
    assert_eq!(decide(POPUP, 0, full, &[MONITOR]), WmState { state: FULLSCREEN, decorations: 0 });
    // A captioned window covering the screen is fullscreen too, keeping its decorations.
    assert_eq!(decide(OVERLAPPED, 0, full, &[MONITOR]).state, FULLSCREEN);
    // Maximized with a caption, covering the screen: maximized.
    assert_eq!(decide(OVERLAPPED | WS_MAXIMIZE, 0, full, &[MONITOR]).state, MAXIMIZED);
    // Minimized: neither.
    assert_eq!(decide(POPUP | WS_MINIMIZE, 0, full, &[MONITOR]).state, 0);
}

#[test]
fn a_smaller_window_keeps_its_style_decorations() {
    let small = Rect { x: 10, y: 10, width: 736, height: 450 };
    assert_eq!(decide(OVERLAPPED, 0, small, &[MONITOR]),
        WmState { state: 0, decorations: MWM_DECOR_TITLE | MWM_DECOR_BORDER | MWM_DECOR_MENU | MWM_DECOR_MINIMIZE | MWM_DECOR_MAXIMIZE });
    assert_eq!(decide(OVERLAPPED | WS_MAXIMIZE, 0, small, &[MONITOR]).state, MAXIMIZED);
    assert_eq!(decorations(OVERLAPPED, WS_EX_TOOLWINDOW), 0);
    assert_eq!(decorations(OVERLAPPED, WS_EX_LAYERED), 0);
    assert_eq!(decorations(0x0080_0000, 0), 0, "a border alone is no caption");
    // A rectangle on no monitor is judged against the primary.
    assert_eq!(decide(POPUP, 0, Rect { x: 5000, y: 0, width: 10, height: 10 }, &[MONITOR]).state, 0);
}

#[test]
fn the_record_round_trips_and_refuses_unknown_bits() {
    let value = WmState { state: FULLSCREEN, decorations: MWM_DECOR_TITLE };
    assert_eq!(WmState::decode(&value.encode()), Ok(value));
    assert!(Record::new(Opcode::WmState, 1, 7, value.encode().to_vec()).is_ok());
    assert!(WmState::decode(&WmState { state: 4, decorations: 0 }.encode()).is_err());
    assert!(WmState::decode(&WmState { state: 0, decorations: 0x80 }.encode()).is_err());
    assert!(Record::new(Opcode::WmState, 1, 7, alloc::vec![0; 4]).is_err());
}
