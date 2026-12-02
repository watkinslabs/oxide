//! An X event the backend consumes without a bridge event does not end a
//! drain. The library reads every event the socket holds at once, so events
//! behind a consumed one are already off the descriptor and will not make it
//! readable again: a drain that stops at the consumed event strands them until
//! unrelated traffic arrives.

use std::time::Duration;

use crate::ffi;
use crate::xvfb_harness::{connect, xvfb};
use crate::{Backend, BridgeCommand, BridgeEvent, InputEvent, Rect};

#[test]
fn input_behind_a_consumed_event_is_not_stranded() {
    let server = xvfb();
    let mut backend = Backend::connect(Some(&server.display)).unwrap();
    let hwnd = 0x93u32;
    backend.handle_command(BridgeCommand::Create { hwnd, title: Vec::new(), rect: Rect { left: 0, top: 0, right: 120, bottom: 90 }, parent: 0, style: 0x1000_0000, ex_style: 0 }).unwrap();
    let xid = backend.xid_for(hwnd).unwrap();
    while backend.poll_event().is_some() {}
    let (conn, _) = unsafe { connect(&server.display) };
    // A client message that is not a close request: read, consumed, no event.
    let mut other = [0u8; 32];
    other[0] = ffi::CLIENT_MESSAGE; other[1] = 32;
    other[4..8].copy_from_slice(&xid.to_ne_bytes());
    let mut button = [0u8; 32];
    button[0] = ffi::BUTTON_PRESS; button[1] = 1;
    button[8..12].copy_from_slice(&xid.to_ne_bytes()); button[12..16].copy_from_slice(&xid.to_ne_bytes());
    button[24..26].copy_from_slice(&30i16.to_ne_bytes()); button[26..28].copy_from_slice(&40i16.to_ne_bytes());
    unsafe {
        ffi::xcb_send_event(conn, 0, xid, 0, other.as_ptr() as *const _);
        ffi::xcb_send_event(conn, 0, xid, ffi::EVENT_BUTTON_PRESS, button.as_ptr() as *const _);
        ffi::xcb_flush(conn);
    }
    std::thread::sleep(Duration::from_millis(200));
    // One drain step, as the event loop takes before it waits on the socket.
    let first = backend.poll_event();
    assert_eq!(first, Some(BridgeEvent::Input(InputEvent::Pointer { hwnd, x: 30, y: 40, buttons: crate::pointer::MK_LBUTTON, wheel: 0, hwheel: 0 })),
        "the press behind a consumed event must come out of the same drain");
    unsafe { ffi::xcb_disconnect(conn); }
}
