//! Activation reaches the window manager as the application's decision, not
//! as a claim the manager weighs against input times it records itself: a
//! window mapped to be active carries no user time, one mapped inactive
//! carries zero, and `_NET_ACTIVE_WINDOW` names a pager source and no time.
use std::ffi::CString;
use std::ptr;
use std::time::{Duration, Instant};

use super::{active_window_data, map_user_time, CURRENT_TIME, SOURCE_PAGER};
use crate::ffi;
use crate::protocol::Frame;
use crate::styles::WS_VISIBLE;
use crate::xvfb_harness::{connect, xvfb};
use crate::{Backend, BridgeCommand, Rect};

const AT: Rect = Rect { left: 10, top: 10, right: 50, bottom: 40 };

#[test]
fn activating_map_carries_no_user_time_and_inactive_map_carries_zero() {
    assert_eq!(map_user_time(true), None);
    assert_eq!(map_user_time(false), Some(0));
    assert_eq!(active_window_data(), [SOURCE_PAGER, CURRENT_TIME, 0, 0, 0]);
}

unsafe fn atom(conn: *mut ffi::Connection, name: &str) -> ffi::Atom {
    let name = CString::new(name).unwrap(); let mut err = ptr::null_mut();
    let reply = ffi::xcb_intern_atom_reply(conn, ffi::xcb_intern_atom(conn, 0, name.as_bytes().len() as u16, name.as_ptr()), &mut err);
    assert!(!reply.is_null()); let atom = (*reply).atom; libc::free(reply.cast()); atom
}

/// `None` when the property is absent, else its CARDINAL words.
unsafe fn cardinals(conn: *mut ffi::Connection, xid: ffi::Window, property: ffi::Atom) -> Option<Vec<u32>> {
    let mut err = ptr::null_mut();
    let reply = ffi::xcb_get_property_reply(conn, ffi::xcb_get_property(conn, 0, xid, property, ffi::ATOM_CARDINAL, 0, 4), &mut err);
    assert!(!reply.is_null());
    let values = if (*reply).type_ == ffi::ATOM_NONE { None } else {
        let len = ffi::xcb_get_property_value_length(reply) as usize / 4;
        Some(std::slice::from_raw_parts(ffi::xcb_get_property_value(reply) as *const u32, len).to_vec())
    };
    libc::free(reply.cast()); values
}

fn show_first_frame(backend: &mut Backend, hwnd: u32, activate: bool) {
    backend.handle_command(BridgeCommand::Create { hwnd, title: Vec::new(), rect: AT, parent: 0, style: WS_VISIBLE, ex_style: 0 }).unwrap();
    backend.handle_command(BridgeCommand::Configure { hwnd, rect: AT }).unwrap();
    // The activation arrives before the first frame maps the window and is
    // held until the server reports it mapped.
    if activate { backend.position(hwnd, None, true).unwrap(); }
    let frame = Frame::new(40, 30, 40, vec![0x0012_3456; 1200], Rect { left: 0, top: 0, right: 40, bottom: 30 }).unwrap();
    backend.handle_command(BridgeCommand::Frame { hwnd, frame }).unwrap();
    backend.flush();
}

/// The `_NET_ACTIVE_WINDOW` data words the server delivered for `xid`, while
/// the backend drains its own events (its MapNotify releases the activation).
unsafe fn active_window_request(conn: *mut ffi::Connection, backend: &mut Backend, xid: ffi::Window, message: ffi::Atom) -> Option<[u32; 5]> {
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        while backend.poll_event().is_some() {}
        backend.flush();
        let raw = ffi::xcb_poll_for_event(conn);
        if raw.is_null() { std::thread::sleep(Duration::from_millis(2)); continue; }
        let bytes = std::slice::from_raw_parts(raw as *const u8, 32).to_vec(); libc::free(raw.cast());
        let word = |at: usize| u32::from_ne_bytes(bytes[at..at + 4].try_into().unwrap());
        if bytes[0] & 0x7f == ffi::CLIENT_MESSAGE && word(4) == xid && word(8) == message {
            return Some([word(12), word(16), word(20), word(24), word(28)]);
        }
    }
    None
}

#[test]
fn deferred_activation_maps_without_user_time_and_asks_as_a_pager() {
    let server = xvfb();
    let mut backend = Backend::connect(Some(&server.display)).unwrap();
    let (conn, root) = unsafe { connect(&server.display) };
    let (user_time, message) = unsafe { (atom(conn, "_NET_WM_USER_TIME"), atom(conn, "_NET_ACTIVE_WINDOW")) };
    // A manager hears client messages sent to the root with the substructure masks.
    unsafe { ffi::xcb_change_window_attributes(conn, root, ffi::CW_EVENT_MASK, [ffi::SUBSTRUCTURE_NOTIFY].as_ptr()); ffi::xcb_flush(conn); }

    show_first_frame(&mut backend, 0xa1, true);
    let active = backend.xid_for(0xa1).unwrap();
    assert_eq!(unsafe { cardinals(conn, active, user_time) }, None, "a map that activates must not carry a user time");
    let data = unsafe { active_window_request(conn, &mut backend, active, message) }.expect("held activation not sent after MapNotify");
    assert_eq!(data, [SOURCE_PAGER, CURRENT_TIME, 0, 0, 0]);

    show_first_frame(&mut backend, 0xa2, false);
    let inactive = backend.xid_for(0xa2).unwrap();
    assert_eq!(unsafe { cardinals(conn, inactive, user_time) }, Some(vec![0]), "a map that does not activate must carry user time zero");
    assert_eq!(unsafe { active_window_request(conn, &mut backend, inactive, message) }, None, "no activation was asked for");
    unsafe { ffi::xcb_disconnect(conn); }
}
