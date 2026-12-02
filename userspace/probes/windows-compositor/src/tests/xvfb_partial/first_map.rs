//! A managed window's map is the window manager's to perform, after the
//! backend has already sent the frame that asked for it; that frame lands on
//! an unmapped window and is gone. The window must still reach the screen as
//! its frame, not as its black background waiting for the backend to answer
//! the exposure: read back the instant the manager maps it, before the
//! backend has handled any event - on first show and on every show after.
use super::*;
use crate::styles::{WS_CAPTION, WS_VISIBLE};
use crate::BridgeCommand;

const MAP_REQUEST: u8 = 20;
const HWND: u32 = 0xc2;

extern "C" {
    fn xcb_clear_area(c: *mut ffi::Connection, exposures: u8, window: ffi::Window, x: i16, y: i16, width: u16, height: u16) -> ffi::VoidCookie;
}

fn not_frame(p: &[u32]) -> usize { p.iter().filter(|v| **v & 0x00ff_ffff != FIRST).count() }

/// Wait for the backend's map request and grant it, as a manager does.
unsafe fn grant_map(wm: *mut ffi::Connection, xid: ffi::Window) {
    for _ in 0..1000 {
        let raw = ffi::xcb_poll_for_event(wm);
        if raw.is_null() { std::thread::sleep(std::time::Duration::from_millis(1)); continue; }
        let request = (*raw).response_type & 0x7f == MAP_REQUEST;
        libc::free(raw as *mut _);
        if request { ffi::xcb_map_window(wm, xid); ffi::xcb_flush(wm); return; }
    }
    panic!("the backend never asked the manager to map the window");
}

fn settle(backend: &mut Backend) { for _ in 0..40 { while backend.poll_event().is_some() {} std::thread::sleep(std::time::Duration::from_millis(2)); } }

#[test]
fn a_managed_window_is_its_frame_the_instant_the_manager_maps_it() {
    let server = xvfb();
    let (wm, root) = unsafe { connect(&server.display) };
    unsafe { ffi::xcb_change_window_attributes(wm, root, ffi::CW_EVENT_MASK, &ffi::SUBSTRUCTURE_REDIRECT); crate::xvfb_harness::child_order(wm, root); }
    let mut backend = Backend::connect(Some(&server.display)).unwrap();
    backend.handle_command(BridgeCommand::Create { hwnd: HWND, title: Vec::new(), rect: Rect { left: 10, top: 10, right: 10 + W as i32, bottom: 10 + H as i32 }, parent: 0, style: WS_CAPTION | WS_VISIBLE, ex_style: 0 }).unwrap();
    let whole = Rect { left: 0, top: 0, right: W as i32, bottom: H as i32 };
    let frame = |damage| crate::protocol::Frame::new(W, H, W, vec![FIRST; (W * H) as usize], damage).unwrap();
    backend.handle_command(BridgeCommand::Frame { hwnd: HWND, frame: frame(whole) }).unwrap();
    backend.flush();
    let xid = backend.xid_for(HWND).unwrap();
    unsafe { grant_map(wm, xid); }
    let first = unsafe { server_image(wm, xid, W, H) };
    assert_eq!(not_frame(&first), 0, "first show: the window reached the screen as its background, not its frame");
    // Once mapped, the window's background is plain again: a server fill is
    // black, so the copy is not held for the life of the window.
    settle(&mut backend);
    unsafe { xcb_clear_area(wm, 0, xid, 0, 0, W as u16, H as u16); ffi::xcb_flush(wm); }
    let cleared = unsafe { server_image(wm, xid, W, H) };
    assert!(cleared.iter().all(|p| *p & 0x00ff_ffff == 0), "the map-time background outlived the map");
    // Shown again after a hide: the manager maps it again, and again the
    // frame is what appears.
    backend.handle_command(BridgeCommand::Hide { hwnd: HWND }).unwrap();
    settle(&mut backend);
    backend.handle_command(BridgeCommand::Show { hwnd: HWND }).unwrap();
    backend.flush();
    unsafe { grant_map(wm, xid); }
    let again = unsafe { server_image(wm, xid, W, H) };
    assert_eq!(not_frame(&again), 0, "re-show: the window reached the screen as its background, not its frame");
    unsafe { ffi::xcb_disconnect(wm); }
}
