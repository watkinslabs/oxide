//! A client surface another X client created is adopted over the window's
//! client area, follows each placement, and outlives its window parked at the
//! root, read back from the server on the creator's own connection.
use std::os::unix::net::UnixStream;
use std::ptr;
use crate::{Backend, BridgeCommand, Rect, StreamTransport, ffi};
use crate::xvfb_harness::{xvfb, connect, send, ack, ack_status, child_order};
use syscall::nt_compositor::{Opcode, Rect as WireRect, client_surface::ClientSurface};

/// The creator's side: an unmapped override-redirect 1x1 window at the root.
unsafe fn create_surface(conn: *mut ffi::Connection, root: ffi::Window) -> ffi::Window {
    let xid = ffi::xcb_generate_id(conn);
    let values = [1u32];
    let cookie = ffi::xcb_create_window(conn, 0, xid, root, 0, 0, 1, 1, 0, ffi::WINDOW_CLASS_INPUT_OUTPUT, 0, ffi::CW_OVERRIDE_REDIRECT, values.as_ptr());
    assert!(ffi::xcb_request_check(conn, cookie).is_null());
    xid
}

unsafe fn geometry(conn: *mut ffi::Connection, xid: ffi::Window) -> (i16, i16, u16, u16) {
    let reply = ffi::xcb_get_geometry_reply(conn, ffi::xcb_get_geometry(conn, xid), &mut ptr::null_mut());
    assert!(!reply.is_null(), "surface {xid:#x} must still exist");
    let value = ((*reply).x, (*reply).y, (*reply).width, (*reply).height); libc::free(reply.cast()); value
}

unsafe fn mapped(conn: *mut ffi::Connection, xid: ffi::Window) -> bool {
    let reply = ffi::xcb_get_window_attributes_reply(conn, ffi::xcb_get_window_attributes(conn, xid), &mut ptr::null_mut());
    assert!(!reply.is_null()); let value = (*reply).map_state != 0; libc::free(reply.cast()); value
}

fn place(xid: u32, x: i32, y: i32, width: u32, height: u32) -> Vec<u8> {
    ClientSurface::Place { xid, rect: WireRect { x, y, width, height } }.encode().unwrap()
}

#[test]
fn a_client_surface_is_placed_over_the_client_area_and_parked_when_its_window_goes() {
    let server = xvfb(); let mut backend = Backend::connect(Some(&server.display)).unwrap();
    let (mut peer, stream) = UnixStream::pair().unwrap(); let mut transport = StreamTransport::from_stream(stream).unwrap();
    let (conn, root) = unsafe { connect(&server.display) };
    backend.handle_command(BridgeCommand::Create { hwnd: 1, parent: 0, style: 0, ex_style: 0, title: vec![], rect: Rect { left: 10, top: 10, right: 210, bottom: 160 } }).unwrap();
    backend.handle_command(BridgeCommand::Show { hwnd: 1 }).unwrap();
    let window = backend.xid_for(1).unwrap();
    let surface = unsafe { create_surface(conn, root) };

    send(&mut peer, Opcode::ClientSurface, 1, 1, place(surface, 4, 24, 192, 122)); ack(&mut peer, &mut backend, &mut transport, 1);
    assert!(unsafe { child_order(conn, window) }.contains(&surface), "adopted into the window's XID");
    assert_eq!(unsafe { geometry(conn, surface) }, (4, 24, 192, 122));
    assert!(unsafe { mapped(conn, surface) });

    // A resize the kernel committed moves it; an empty client area hides it.
    send(&mut peer, Opcode::ClientSurface, 2, 1, place(surface, 4, 24, 100, 60)); ack(&mut peer, &mut backend, &mut transport, 2);
    assert_eq!(unsafe { geometry(conn, surface) }, (4, 24, 100, 60));
    send(&mut peer, Opcode::ClientSurface, 3, 1, place(surface, 4, 24, 0, 0)); ack(&mut peer, &mut backend, &mut transport, 3);
    assert!(!unsafe { mapped(conn, surface) });
    send(&mut peer, Opcode::ClientSurface, 4, 1, place(surface, 4, 24, 192, 122)); ack(&mut peer, &mut backend, &mut transport, 4);
    assert!(unsafe { mapped(conn, surface) });

    // A window this backend presents is never adopted; nor is a vanished XID.
    assert!(backend.handle_command(BridgeCommand::ClientSurface { hwnd: 1, surface: ClientSurface::Place { xid: window, rect: WireRect { x: 0, y: 0, width: 5, height: 5 } } }).is_err());
    send(&mut peer, Opcode::ClientSurface, 5, 1, place(0x00ff_fff1, 0, 0, 5, 5)); ack_status(&mut peer, &mut backend, &mut transport, 5, 1);

    backend.handle_command(BridgeCommand::Destroy { hwnd: 1 }).unwrap();
    assert!(unsafe { child_order(conn, root) }.contains(&surface), "the surface outlives its window at the root");
    assert!(!unsafe { mapped(conn, surface) });
    unsafe { ffi::xcb_disconnect(conn); }
}

#[test]
fn a_detached_surface_is_forgotten_and_parked() {
    let server = xvfb(); let mut backend = Backend::connect(Some(&server.display)).unwrap();
    let (conn, root) = unsafe { connect(&server.display) };
    backend.handle_command(BridgeCommand::Create { hwnd: 1, parent: 0, style: 0, ex_style: 0, title: vec![], rect: Rect { left: 0, top: 0, right: 100, bottom: 100 } }).unwrap();
    let window = backend.xid_for(1).unwrap();
    let surface = unsafe { create_surface(conn, root) };
    let placed = ClientSurface::Place { xid: surface, rect: WireRect { x: 0, y: 0, width: 100, height: 100 } };
    backend.handle_command(BridgeCommand::ClientSurface { hwnd: 1, surface: placed }).unwrap();
    assert!(unsafe { child_order(conn, window) }.contains(&surface));
    backend.handle_command(BridgeCommand::ClientSurface { hwnd: 1, surface: ClientSurface::Detach { xid: surface } }).unwrap();
    assert!(unsafe { child_order(conn, root) }.contains(&surface));
    assert!(!unsafe { mapped(conn, surface) });
    assert!(backend.handle_command(BridgeCommand::ClientSurface { hwnd: 1, surface: ClientSurface::Detach { xid: surface } }).is_err(), "a second detach names no surface");
    unsafe { ffi::xcb_disconnect(conn); }
}

#[test]
fn a_top_level_whose_client_area_is_a_placed_surface_maps_without_a_frame() {
    let server = xvfb(); let mut backend = Backend::connect(Some(&server.display)).unwrap();
    let (conn, root) = unsafe { connect(&server.display) };
    backend.handle_command(BridgeCommand::Create { hwnd: 1, parent: 0, style: 0, ex_style: 0, title: vec![], rect: Rect { left: 10, top: 10, right: 170, bottom: 130 } }).unwrap();
    backend.handle_command(BridgeCommand::Show { hwnd: 1 }).unwrap();
    let window = backend.xid_for(1).unwrap();
    assert!(!unsafe { mapped(conn, window) }, "no picture yet: held back");
    let surface = unsafe { create_surface(conn, root) };
    let half = ClientSurface::Place { xid: surface, rect: WireRect { x: 0, y: 0, width: 160, height: 60 } };
    backend.handle_command(BridgeCommand::ClientSurface { hwnd: 1, surface: half }).unwrap();
    assert!(!unsafe { mapped(conn, window) }, "half the window is still nobody's pixels");
    let whole = ClientSurface::Place { xid: surface, rect: WireRect { x: 0, y: 0, width: 160, height: 120 } };
    backend.handle_command(BridgeCommand::ClientSurface { hwnd: 1, surface: whole }).unwrap();
    assert!(unsafe { mapped(conn, window) }, "the surface covers the window: a complete picture");
    assert!(unsafe { mapped(conn, surface) });
    unsafe { ffi::xcb_disconnect(conn); }
}
