//! A top level's stored margins travel with every snapshot the display is
//! handed, as the band they extend over its surface; a child's never do.
use super::*;
use gui::DwmMargins;
use wire::extended_frame::ExtendedFrame;

#[test]
fn a_top_level_snapshot_carries_its_band_and_a_child_none() {
    let (mut state, id) = super::tests::state();
    state.set_presentation_ready(id, true).unwrap();
    assert_eq!(update_snapshot(&state, id.raw() as u64).unwrap().unwrap().extended, None);
    state.set_dwm_margins(id, DwmMargins { left: 0, right: 0, top: 34, bottom: 0 }).unwrap();
    let value = update_snapshot(&state, id.raw() as u64).unwrap().unwrap();
    assert_eq!(value.extended, Some(ExtendedFrame::Band { left: 0, top: 34, right: 0, bottom: 0 }));
    assert!(Record::new(Opcode::ExtendedFrame, 1, id.raw() as u64, value.extended.unwrap().encode()).is_ok());
    let child = state.create(1, Some(id), 0).unwrap();
    state.set_rect(child, WindowRect { left: 0, top: 0, right: 20, bottom: 20 }).unwrap();
    state.set_dwm_margins(child, DwmMargins { left: -1, right: -1, top: -1, bottom: -1 }).unwrap();
    assert_eq!(snapshot(&state, child.raw() as u64).unwrap().extended, None);
}

/// A layered window's alpha travels with its snapshot as the display opacity,
/// a record the wire accepts; alpha 0 is fully transparent.
#[test]
fn a_layered_snapshot_carries_its_opacity() {
    let (mut state, id) = super::tests::state();
    state.set_presentation_ready(id, true).unwrap();
    assert_eq!(update_snapshot(&state, id.raw() as u64).unwrap().unwrap().opacity, wire::OPAQUE);
    state.set_ex_style_bits(id, ipc::win32_window::styles::WS_EX_LAYERED, 0).unwrap();
    state.set_layered_attributes(id, gui::LayeredAttributes { color_key: 0, alpha: 0, flags: gui::LWA_ALPHA }).unwrap();
    let value = update_snapshot(&state, id.raw() as u64).unwrap().unwrap();
    assert_eq!(value.opacity, 0);
    assert!(Record::new(Opcode::Opacity, 1, id.raw() as u64, value.opacity.to_le_bytes().to_vec()).is_ok());
    assert!(Record::new(Opcode::Opacity, 1, id.raw() as u64, alloc::vec![0; 3]).is_err());
}

/// A top level's snapshot carries the styles and extent its window-manager
/// state is decided from: a screen-sized popup is fullscreen without
/// decorations; a child has no window-manager state.
#[test]
fn a_screen_sized_popup_snapshot_is_fullscreen() {
    let (mut state, id) = super::tests::state();
    state.set_presentation_ready(id, true).unwrap();
    state.set_window_styles(id, 0x8000_0000, 0).unwrap();
    state.set_rect(id, WindowRect { left: 0, top: 0, right: 1280, bottom: 800 }).unwrap();
    let monitor = wire::Monitor { monitor: wire::Rect { x: 0, y: 0, width: 1280, height: 800 }, workarea: wire::Rect { x: 0, y: 32, width: 1280, height: 768 } };
    let value = update_snapshot(&state, id.raw() as u64).unwrap().unwrap();
    assert_eq!(value.wm_state(&[monitor]), Some(wire::wm_state::WmState { state: wire::wm_state::FULLSCREEN, decorations: 0 }));
    let child = state.create(1, Some(id), 0).unwrap();
    state.set_rect(child, WindowRect { left: 0, top: 0, right: 20, bottom: 20 }).unwrap();
    assert_eq!(snapshot(&state, child.raw() as u64).unwrap().wm_state(&[monitor]), None);
}
