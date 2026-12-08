//! Puzzles' frame window, replayed against a real server in the order the
//! kernel publishes it: the frame created hidden, its status bar created as a
//! visible zero-size child, the status bar placed, the frame resized to the
//! puzzle, named, shown and painted. The frame reaches the screen with its
//! child on it. A child-styled creation with parent 0 is a child of the
//! desktop window, a top level on the root (the kernel refuses a child with
//! no parent before any window exists), and changes nothing about the
//! windows already present.

use std::ptr;

use crate::ffi;
use crate::protocol::Frame;
use crate::styles::{WS_CAPTION, WS_CHILD, WS_SYSMENU, WS_THICKFRAME, WS_VISIBLE};
use crate::xvfb_harness::{connect, xvfb};
use crate::{Backend, BackendError, BridgeCommand, Rect};

const VIEWABLE: u8 = 2;
const FACE: u32 = 0x00c0_c0c0;
const FRAME: u32 = 0x1;
const STATUS: u32 = 0x3;

unsafe fn map_state(conn: *mut ffi::Connection, xid: ffi::Window) -> u8 {
    let mut err = ptr::null_mut();
    let reply = ffi::xcb_get_window_attributes_reply(conn, ffi::xcb_get_window_attributes(conn, xid), &mut err);
    assert!(!reply.is_null());
    let state = (*reply).map_state; libc::free(reply as *mut _); state
}

#[test]
fn a_frame_with_a_status_bar_child_is_configured_shown_and_mapped() {
    let server = xvfb();
    let mut backend = Backend::connect(Some(&server.display)).unwrap();
    let (conn, root) = unsafe { connect(&server.display) };
    let style = WS_CAPTION | WS_SYSMENU | WS_THICKFRAME;
    backend.handle_command(BridgeCommand::Create { hwnd: FRAME, title: "Mines".encode_utf16().collect(), rect: Rect { left: 0, top: 32, right: 300, bottom: 232 }, parent: 0, style, ex_style: 0 }).unwrap();
    backend.handle_command(BridgeCommand::Hide { hwnd: FRAME }).unwrap();
    // A child of the desktop window: a top level on the root, not on the frame.
    backend.handle_command(BridgeCommand::Create { hwnd: 0x2, title: Vec::new(), rect: Rect { left: 0, top: 0, right: 0, bottom: 0 }, parent: 0, style: WS_CHILD | WS_VISIBLE, ex_style: 0 }).unwrap();
    assert_eq!(backend.parent_xid_for(0x2), Some(root));
    // A child naming a window the display does not know is refused.
    assert!(matches!(backend.handle_command(BridgeCommand::Create { hwnd: 0x4, title: Vec::new(), rect: Rect { left: 0, top: 0, right: 0, bottom: 0 }, parent: 0x99, style: WS_CHILD | WS_VISIBLE, ex_style: 0 }), Err(BackendError::InvalidCommand)));
    assert!(backend.xid_for(0x4).is_none());
    backend.handle_command(BridgeCommand::Create { hwnd: STATUS, title: Vec::new(), rect: Rect { left: 0, top: 0, right: 0, bottom: 0 }, parent: FRAME as u64, style: WS_CHILD | WS_VISIBLE, ex_style: 0 }).unwrap();
    backend.handle_command(BridgeCommand::Configure { hwnd: STATUS, rect: Rect { left: 0, top: 106, right: 120, bottom: 130 } }).unwrap();
    backend.handle_command(BridgeCommand::Configure { hwnd: FRAME, rect: Rect { left: 0, top: 32, right: 120, bottom: 162 } }).unwrap();
    // A name at the Title record's bound is accepted like any other.
    backend.handle_command(BridgeCommand::SetTitle { hwnd: FRAME, title: vec![b'a' as u16; crate::protocol::MAX_TITLE_UNITS] }).unwrap();
    backend.handle_command(BridgeCommand::Show { hwnd: FRAME }).unwrap();
    backend.handle_command(BridgeCommand::Frame { hwnd: FRAME, frame: Frame::new(120, 130, 120, vec![FACE; 120 * 130], Rect { left: 0, top: 0, right: 120, bottom: 130 }).unwrap() }).unwrap();
    backend.flush();
    let (frame, status) = (backend.xid_for(FRAME).unwrap(), backend.xid_for(STATUS).unwrap());
    assert_eq!(unsafe { map_state(conn, frame) }, VIEWABLE, "the frame window never reached the screen");
    assert_eq!(unsafe { map_state(conn, status) }, VIEWABLE, "the status bar is not on the frame");
    unsafe { ffi::xcb_disconnect(conn); }
}
