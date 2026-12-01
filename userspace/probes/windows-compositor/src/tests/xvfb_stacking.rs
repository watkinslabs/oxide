//! Actual server stacking and window-manager request boundary.
use std::ptr;
use crate::{Backend, BridgeCommand, Rect};
use crate::ffi;
use crate::xvfb_harness::{child_order, connect, xvfb};

const CONFIGURE_REQUEST: u8 = 23;

fn create(backend: &mut Backend, hwnd: u32, parent: u64) {
    backend.handle_command(BridgeCommand::Create { hwnd, title: Vec::new(),
        rect: Rect { left: 0, top: 0, right: 60, bottom: 40 }, parent,
        style: if parent == 0 { 0 } else { 0x4000_0000 }, ex_style: 0 }).unwrap();
}

#[test]
fn preceding_sibling_projection_preserves_complete_top_to_bottom_order() {
    let server = xvfb();
    let mut backend = Backend::connect(Some(&server.display)).unwrap();
    create(&mut backend, 0xb0, 0);
    for hwnd in [0xb1, 0xb2, 0xb3] { create(&mut backend, hwnd, 0xb0); }
    backend.position(0xb1, Some(0), false).unwrap();
    backend.position(0xb2, Some(0xb1), false).unwrap();
    backend.position(0xb3, Some(0xb2), false).unwrap();
    let (conn, _) = unsafe { connect(&server.display) };
    let expected: Vec<_> = [0xb3, 0xb2, 0xb1].map(|hwnd| backend.xid_for(hwnd).unwrap()).into();
    assert_eq!(unsafe { child_order(conn, backend.xid_for(0xb0).unwrap()) }, expected);
    unsafe { ffi::xcb_disconnect(conn); }
}

/// Top-level order belongs to the window manager. A decorated window is
/// reparented into its frame, so the client-named sibling is not its X sibling:
/// a sibling request is refused by the server and, forwarded to the manager,
/// names a window it does not stack. No request of either kind is sent; only a
/// window becoming topmost asks to be raised.
#[test]
fn top_level_sibling_insertion_sends_no_stacking_request() {
    let server = xvfb();
    let mut backend = Backend::connect(Some(&server.display)).unwrap();
    create(&mut backend, 0xb1, 0);
    create(&mut backend, 0xb2, 0);
    let first = backend.xid_for(0xb1).unwrap();
    let second = backend.xid_for(0xb2).unwrap();
    let (conn, root) = unsafe { connect(&server.display) };
    let mut frames = Vec::new();
    for xid in [first, second] {
        unsafe {
            let frame = ffi::xcb_generate_id(conn);
            ffi::xcb_create_window(conn, 0, frame, root, 0, 0, 80, 60, 0,
                ffi::WINDOW_CLASS_INPUT_OUTPUT, 0, 0, ptr::null());
            ffi::xcb_reparent_window(conn, xid, frame, 0, 0);
            frames.push(frame);
        }
    }
    unsafe {
        ffi::xcb_change_window_attributes(conn, root, ffi::CW_EVENT_MASK, &ffi::SUBSTRUCTURE_NOTIFY);
        child_order(conn, root); // Round trip orders reparenting and event selection before backend request.
    }
    let before = unsafe { child_order(conn, root) };
    backend.position(0xb2, Some(0xb1), false).expect("a top-level sibling insertion is not a stacking failure");
    backend.position(0xb1, Some(1), false).expect("a top-level bottom insertion is not a stacking failure");
    assert_eq!(unsafe { child_order(conn, root) }, before);
    let mut requests = 0;
    loop {
        let event = unsafe { ffi::xcb_poll_for_event(conn) };
        if event.is_null() { break; }
        if unsafe { *event.cast::<u8>() } & 0x7f == CONFIGURE_REQUEST { requests += 1; }
        unsafe { libc::free(event.cast()); }
    }
    assert_eq!(requests, 0, "top-level stacking must not be forwarded to the window manager with a sibling");
    unsafe { ffi::xcb_disconnect(conn); }
}

#[test]
fn restack_projection_raises_only_toplevels_becoming_top() {
    use crate::x11::position::{restack_for, Restack};
    assert_eq!(restack_for(0, true), Restack::Raise);
    assert_eq!(restack_for(u64::MAX, true), Restack::Raise);
    assert_eq!(restack_for(u64::MAX - 1, true), Restack::Raise);
    assert_eq!(restack_for(1, true), Restack::None);
    assert_eq!(restack_for(0x10_0004, true), Restack::None);
    assert_eq!(restack_for(1, false), Restack::Lower);
    assert_eq!(restack_for(0x10_0004, false), Restack::Below(0x10_0004));
}

#[test]
fn server_destroyed_top_level_is_an_error_not_a_window_manager_request() {
    let server = xvfb();
    let mut backend = Backend::connect(Some(&server.display)).unwrap();
    create(&mut backend, 0xb1, 0);
    create(&mut backend, 0xb2, 0);
    let (conn, root) = unsafe { connect(&server.display) };
    unsafe {
        ffi::xcb_destroy_window(conn, backend.xid_for(0xb2).unwrap());
        child_order(conn, root);
    }
    assert!(matches!(backend.position(0xb2, Some(0), false), Err(crate::BackendError::X11)));
    unsafe { ffi::xcb_disconnect(conn); }
}
