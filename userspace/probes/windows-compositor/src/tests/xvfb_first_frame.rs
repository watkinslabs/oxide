//! A shown top level reaches the screen with its first frame, never before:
//! read back from a real server, so a window mapped ahead of its pixels shows
//! as viewable with no frame and fails here.

use std::ptr;

use crate::ffi;
use crate::protocol::Frame;
use crate::styles::{WS_CHILD, WS_VISIBLE};
use crate::xvfb_harness::{connect, xvfb};
use crate::{Backend, BridgeCommand, Rect};

const VIEWABLE: u8 = 2;
const COLOUR: u32 = 0x0033_6699;

unsafe fn attributes(conn: *mut ffi::Connection, xid: ffi::Window) -> (u8, u8) {
    let mut err = ptr::null_mut();
    let reply = ffi::xcb_get_window_attributes_reply(conn, ffi::xcb_get_window_attributes(conn, xid), &mut err);
    assert!(!reply.is_null());
    let state = ((*reply).map_state, (*reply).bit_gravity); libc::free(reply as *mut _); state
}
unsafe fn map_state(conn: *mut ffi::Connection, xid: ffi::Window) -> u8 { attributes(conn, xid).0 }

/// Every pixel the server holds for a rectangle of the root, as stored words.
unsafe fn root_pixels(conn: *mut ffi::Connection, root: ffi::Window, r: Rect) -> Vec<u32> {
    let (w, h) = ((r.right - r.left) as u16, (r.bottom - r.top) as u16);
    let mut err = ptr::null_mut();
    let reply = ffi::xcb_get_image_reply(conn, ffi::xcb_get_image(conn, ffi::IMAGE_FORMAT_Z_PIXMAP, root, r.left as i16, r.top as i16, w, h, u32::MAX), &mut err);
    assert!(!reply.is_null());
    let len = ffi::xcb_get_image_data_length(reply) as usize;
    let data = std::slice::from_raw_parts(ffi::xcb_get_image_data(reply), len);
    let words = data.chunks_exact(4).map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]) & 0x00ff_ffff).collect();
    libc::free(reply as *mut _); words
}

fn whole(width: u32, height: u32) -> Frame {
    Frame::new(width, height, width, vec![COLOUR; (width * height) as usize], Rect { left: 0, top: 0, right: width as i32, bottom: height as i32 }).unwrap()
}

/// Created visible, shown later, and an owned popup: each stays off the
/// screen until its first frame, then shows exactly that frame. A child
/// control is not deferred: it shows its parent's pixels until it draws.
#[test]
fn a_shown_top_level_is_not_viewable_before_its_first_frame() {
    let server = xvfb();
    let mut backend = Backend::connect(Some(&server.display)).unwrap();
    let (conn, root) = unsafe { connect(&server.display) };
    let at = Rect { left: 40, top: 30, right: 100, bottom: 70 };
    // (hwnd, created style, owner, needs Show)
    for (hwnd, style, owner, show) in [(0xf1u32, WS_VISIBLE, 0u64, false), (0xf2, 0, 0, true), (0xf3, WS_VISIBLE, 0xf1, false)] {
        backend.handle_command(BridgeCommand::Create { hwnd, title: Vec::new(), rect: at, parent: owner, style, ex_style: 0 }).unwrap();
        if show { backend.handle_command(BridgeCommand::Show { hwnd }).unwrap(); }
        backend.handle_command(BridgeCommand::Configure { hwnd, rect: at }).unwrap();
        backend.flush();
        let xid = backend.xid_for(hwnd).unwrap();
        // A resize keeps the surviving pixels where they were drawn.
        assert_eq!(unsafe { attributes(conn, xid) }.1 as u32, ffi::GRAVITY_NORTH_WEST);
        assert_ne!(unsafe { map_state(conn, xid) }, VIEWABLE, "hwnd {hwnd:#x} reached the screen before any frame");
        backend.handle_command(BridgeCommand::Frame { hwnd, frame: whole(60, 40) }).unwrap();
        assert_eq!(unsafe { map_state(conn, xid) }, VIEWABLE, "hwnd {hwnd:#x} stayed off the screen after its first frame");
        let pixels = unsafe { root_pixels(conn, root, at) };
        let wrong = pixels.iter().filter(|p| **p != COLOUR).count();
        assert_eq!(wrong, 0, "hwnd {hwnd:#x}: {wrong} pixels are not the first frame");
    }
    for hwnd in [0xf3, 0xf2, 0xf1] { backend.handle_command(BridgeCommand::Destroy { hwnd }).unwrap(); }
    backend.handle_command(BridgeCommand::Create { hwnd: 0xe1, title: Vec::new(), rect: at, parent: 0, style: WS_VISIBLE, ex_style: 0 }).unwrap();
    backend.handle_command(BridgeCommand::Frame { hwnd: 0xe1, frame: whole(60, 40) }).unwrap();
    let child = Rect { left: 5, top: 5, right: 25, bottom: 15 };
    backend.handle_command(BridgeCommand::Create { hwnd: 0xe2, title: Vec::new(), rect: child, parent: 0xe1, style: WS_CHILD | WS_VISIBLE, ex_style: 0 }).unwrap();
    backend.flush();
    assert_eq!(unsafe { map_state(conn, backend.xid_for(0xe2).unwrap()) }, VIEWABLE, "a child control waits for no frame of its own");
    let pixels = unsafe { root_pixels(conn, root, Rect { left: 45, top: 35, right: 65, bottom: 45 }) };
    assert!(pixels.iter().all(|p| *p == COLOUR), "an undrawn child must show its parent's pixels, not a fill");
    unsafe { ffi::xcb_disconnect(conn); }
}
