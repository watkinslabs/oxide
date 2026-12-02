//! A resize keeps the pixels both extents share. A drop list is hidden,
//! resized for its next item count and shown again; a top level is resized
//! while mapped and then exposed. Each time the display's background fill is
//! black, so any exposure the backend answers from nothing shows as black
//! until the window repaints - read back from the server before any frame.
use super::*;
use crate::{BridgeCommand, BridgeEvent};

extern "C" {
    fn xcb_clear_area(c: *mut ffi::Connection, exposures: u8, window: ffi::Window, x: i16, y: i16, width: u16, height: u16) -> ffi::VoidCookie;
}

const NARROW: u32 = W - 12;
const TALL: u32 = H + 10;

/// Every bridge event the backend produces while the server settles.
fn drain(f: &mut Fixture) -> Vec<BridgeEvent> {
    let mut events = Vec::new();
    for _ in 0..40 {
        f.backend.flush();
        while let Some(event) = f.backend.poll_event() { events.push(event); }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    events
}

/// Pixels of `kept` that are not the window's last frame.
fn lost(displayed: &[u32], width: u32, kept: Rect) -> usize {
    (kept.top..kept.bottom).flat_map(|y| (kept.left..kept.right).map(move |x| (y as u32 * width + x as u32) as usize))
        .filter(|i| displayed[*i] & 0x00ff_ffff != FIRST).count()
}

#[test]
fn a_hidden_window_resized_and_shown_again_keeps_its_surviving_pixels() {
    let mut f = Fixture::open(W, H);
    f.present(W, H, Rect { left: 0, top: 0, right: W as i32, bottom: H as i32 }, FIRST);
    drain(&mut f);
    f.backend.handle_command(BridgeCommand::Hide { hwnd: 0xb1 }).unwrap();
    f.backend.handle_command(BridgeCommand::Configure { hwnd: 0xb1, rect: Rect { left: 0, top: 0, right: NARROW as i32, bottom: TALL as i32 } }).unwrap();
    f.backend.handle_command(BridgeCommand::Show { hwnd: 0xb1 }).unwrap();
    let kept = Rect { left: 0, top: 0, right: NARROW as i32, bottom: H as i32 };
    assert_eq!(f.backend.retained_for_test(0xb1).unwrap().1, vec![kept], "the resized surface holds exactly what both extents share");
    // The grown band was never drawn at this extent, so the window waits for
    // it rather than showing it black; repainting only that band completes it.
    f.backend.flush();
    assert_ne!(unsafe { map_state(f.conn, f.xid) }, VIEWABLE, "a resized window was shown with an undrawn band");
    f.present(NARROW, TALL, Rect { left: 0, top: H as i32, right: NARROW as i32, bottom: TALL as i32 }, SECOND);
    let events = drain(&mut f);
    let (displayed, _, _) = f.displayed_and_retained(NARROW, TALL);
    assert_eq!(lost(&displayed, NARROW, kept), 0, "surviving pixels showed the background fill instead of the last frame");
    assert!(displayed[(H * NARROW) as usize..].iter().all(|p| p & 0x00ff_ffff == SECOND), "the repainted band");
    for event in events {
        if let BridgeEvent::Damage { rect, .. } = event {
            assert!(rect.bottom > kept.bottom, "an exposure the surface holds went to the window: {rect:?}");
        }
    }
}

#[test]
fn every_exposure_of_a_resized_window_is_answered_from_its_surface() {
    let mut f = Fixture::open(W, H);
    f.present(W, H, Rect { left: 0, top: 0, right: W as i32, bottom: H as i32 }, FIRST);
    f.backend.handle_command(BridgeCommand::Configure { hwnd: 0xb1, rect: Rect { left: 0, top: 0, right: NARROW as i32, bottom: TALL as i32 } }).unwrap();
    drain(&mut f);
    // Fill the whole window with its background and expose it, as the
    // server does when an overlapping window goes away. Part of the exposure
    // is held, part was never drawn at this extent.
    unsafe { xcb_clear_area(f.conn, 1, f.xid, 0, 0, NARROW as u16, TALL as u16); ffi::xcb_flush(f.conn); }
    let events = drain(&mut f);
    let kept = Rect { left: 0, top: 0, right: NARROW as i32, bottom: H as i32 };
    let (displayed, _, _) = f.displayed_and_retained(NARROW, TALL);
    assert_eq!(lost(&displayed, NARROW, kept), 0, "a partly held exposure left the held part black");
    assert!(events.iter().any(|e| matches!(e, BridgeEvent::Damage { .. })), "the never-drawn part still goes to the window");
}
