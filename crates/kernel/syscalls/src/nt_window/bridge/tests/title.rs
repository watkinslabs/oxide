//! A window's text never decides whether its geometry and visibility reach
//! the display. Puzzles' frame window held 3304 units of text (an ANSI caption
//! read as wide, 9624 UTF-8 bytes); every later update then failed in silence
//! and the window was never configured or mapped.
use super::*;
use alloc::vec;

#[test]
fn a_text_past_the_title_bound_still_publishes_geometry_and_visibility() {
    let (mut state, id) = super::tests::state();
    state.set_presentation_ready(id, true).unwrap();
    let long: Vec<u16> = vec![0x4e2d; 3304]; // three UTF-8 bytes each
    state.set_text(id, &long).unwrap();
    state.set_rect(id, WindowRect { left: 0, top: 32, right: 235, bottom: 291 }).unwrap();
    let value = update_snapshot(&state, id.raw() as u64).unwrap().expect("ready window publishes");
    assert_eq!(value.rect, wire::Rect { x: 0, y: 32, width: 235, height: 259 });
    assert!(value.visible);
    assert!(value.title.len() <= wire::MAX_TITLE && value.title.len() > wire::MAX_TITLE - 3);
    assert_eq!(value.title.len() % 3, 0, "cut on a whole character");
    assert!(core::str::from_utf8(&value.title).is_ok());
    // The record the title travels in accepts it.
    assert!(Record::new(Opcode::Title, 1, id.raw() as u64, value.title).is_ok());
}
