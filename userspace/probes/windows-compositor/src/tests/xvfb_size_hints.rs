//! A top level carries WM_NORMAL_HINTS with its own position and static
//! gravity from creation and after each placement, so a window manager that
//! manages it keeps it where the Windows rectangle says; a child carries none.
use std::ptr;
use crate::{Backend, BridgeCommand, Rect, ffi};
use crate::xvfb_harness::{xvfb, connect};

/// The window's WM_NORMAL_HINTS words, empty when unset.
unsafe fn hints(conn: *mut ffi::Connection, xid: ffi::Window) -> Vec<u32> {
    const WM_NORMAL_HINTS: ffi::Atom = 40;
    let reply = ffi::xcb_get_property_reply(conn, ffi::xcb_get_property(conn, 0, xid, WM_NORMAL_HINTS, 0, 0, 64), &mut ptr::null_mut());
    assert!(!reply.is_null());
    let len = ffi::xcb_get_property_value_length(reply) as usize / 4;
    let words = std::slice::from_raw_parts(ffi::xcb_get_property_value(reply) as *const u32, len).to_vec();
    libc::free(reply.cast()); words
}

#[test]
fn a_top_level_keeps_its_position_hint_and_a_child_has_none() {
    const P_POSITION: u32 = 1 << 2; const P_WIN_GRAVITY: u32 = 1 << 9; const STATIC_GRAVITY: u32 = 10;
    let server = xvfb(); let mut backend = Backend::connect(Some(&server.display)).unwrap();
    let (conn, _) = unsafe { connect(&server.display) };
    backend.handle_command(BridgeCommand::Create { hwnd: 1, parent: 0, style: 0x04c0_0000, ex_style: 0x100, title: vec![], rect: Rect { left: 30, top: 40, right: 130, bottom: 140 } }).unwrap();
    backend.handle_command(BridgeCommand::Create { hwnd: 2, parent: 1, style: 0x4000_0000, ex_style: 0, title: vec![], rect: Rect { left: 5, top: 5, right: 25, bottom: 25 } }).unwrap();
    let (top, child) = (backend.xid_for(1).unwrap(), backend.xid_for(2).unwrap());
    let words = unsafe { hints(conn, top) };
    assert_eq!(words.len(), 18, "WM_SIZE_HINTS is 18 words");
    assert_eq!(words[0] & (P_POSITION | P_WIN_GRAVITY), P_POSITION | P_WIN_GRAVITY);
    assert_eq!((words[1] as i32, words[2] as i32, words[17]), (30, 40, STATIC_GRAVITY));
    assert!(unsafe { hints(conn, child) }.is_empty());
    backend.handle_command(BridgeCommand::Configure { hwnd: 1, rect: Rect { left: -20, top: 300, right: 80, bottom: 400 } }).unwrap();
    let words = unsafe { hints(conn, top) };
    assert_eq!((words[1] as i32, words[2] as i32), (-20, 300), "a placement moves the hint with the window");
}
