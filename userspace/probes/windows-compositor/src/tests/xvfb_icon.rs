//! The icon a window manager reads for a top level, read back from the server
//! on a second connection: the bridge's Icon record becomes `_NET_WM_ICON`
//! exactly, and an empty record removes it; an Opacity record becomes
//! `_NET_WM_WINDOW_OPACITY` the same way.

use std::ffi::CString;
use std::os::unix::net::UnixStream;
use std::ptr;

use syscall::nt_compositor::{icon, Opcode};
use crate::ffi;
use crate::xvfb_harness::{ack, connect, rect, send, xvfb};
use crate::{Backend, StreamTransport};

/// Every cardinal of one window's `_NET_WM_ICON`, or none when it is absent.
unsafe fn icon_property(conn: *mut ffi::Connection, window: ffi::Window) -> Option<Vec<u32>> { cardinal_property(conn, window, "_NET_WM_ICON") }

/// Every cardinal of one window property, or none when it is absent.
unsafe fn cardinal_property(conn: *mut ffi::Connection, window: ffi::Window, property: &str) -> Option<Vec<u32>> {
    let name = CString::new(property).unwrap();
    let mut error = ptr::null_mut();
    let atom_reply = ffi::xcb_intern_atom_reply(conn, ffi::xcb_intern_atom(conn, 0, name.as_bytes().len() as u16, name.as_ptr()), &mut error);
    assert!(!atom_reply.is_null());
    let atom = (*atom_reply).atom; libc::free(atom_reply as *mut _);
    let reply = ffi::xcb_get_property_reply(conn, ffi::xcb_get_property(conn, 0, window, atom, 0, 0, u32::MAX / 4), &mut error);
    assert!(!reply.is_null());
    let (format, len) = ((*reply).format, ffi::xcb_get_property_value_length(reply));
    let values = (format == 32).then(|| std::slice::from_raw_parts(ffi::xcb_get_property_value(reply) as *const u32, len as usize / 4).to_vec());
    libc::free(reply as *mut _);
    values
}

fn image(width: u32, height: u32, seed: u32) -> icon::Image {
    icon::Image { width, height, argb: (0..width * height).map(|i| 0xff00_0000 | (seed << 16) | i).collect() }
}

#[test]
fn an_icon_record_becomes_the_top_levels_net_wm_icon_and_an_empty_one_removes_it() {
    let server = xvfb();
    let mut backend = Backend::connect(Some(&server.display)).unwrap();
    backend.seed_test_ewmh();
    let (mut peer, bridge) = UnixStream::pair().unwrap();
    let mut transport = StreamTransport::from_stream(bridge).unwrap();
    let top = 0xb1u64;
    let mut create = rect(0, 0, 64, 64);
    create.extend_from_slice(&0u64.to_le_bytes()); create.extend_from_slice(&0u32.to_le_bytes()); create.extend_from_slice(&0u32.to_le_bytes());
    send(&mut peer, Opcode::Create, 1, top, create); ack(&mut peer, &mut backend, &mut transport, 1);
    let xid = backend.xid_for(top as u32).unwrap();
    let (conn, _) = unsafe { connect(&server.display) };
    assert_eq!(unsafe { icon_property(conn, xid) }, None);

    let images = vec![image(32, 32, 1), image(16, 16, 2)];
    send(&mut peer, Opcode::Icon, 2, top, icon::encode(&images).unwrap()); ack(&mut peer, &mut backend, &mut transport, 2);
    let mut expected = vec![32, 32]; expected.extend_from_slice(&images[0].argb);
    expected.extend_from_slice(&[16, 16]); expected.extend_from_slice(&images[1].argb);
    assert_eq!(unsafe { icon_property(conn, xid) }, Some(expected));

    send(&mut peer, Opcode::Icon, 3, top, Vec::new()); ack(&mut peer, &mut backend, &mut transport, 3);
    assert_eq!(unsafe { icon_property(conn, xid) }, None);
    unsafe { ffi::xcb_disconnect(conn); }
}

/// A layered window's opacity record becomes `_NET_WM_WINDOW_OPACITY`; an
/// opaque one removes it, so the window manager shows it opaque again.
#[test]
fn an_opacity_record_becomes_the_net_wm_window_opacity_and_opaque_removes_it() {
    let server = xvfb();
    let mut backend = Backend::connect(Some(&server.display)).unwrap();
    backend.seed_test_ewmh();
    let (mut peer, bridge) = UnixStream::pair().unwrap();
    let mut transport = StreamTransport::from_stream(bridge).unwrap();
    let top = 0xb2u64;
    let mut create = rect(0, 0, 64, 64);
    create.extend_from_slice(&0u64.to_le_bytes()); create.extend_from_slice(&0u32.to_le_bytes()); create.extend_from_slice(&0u32.to_le_bytes());
    send(&mut peer, Opcode::Create, 1, top, create); ack(&mut peer, &mut backend, &mut transport, 1);
    let xid = backend.xid_for(top as u32).unwrap();
    let (conn, _) = unsafe { connect(&server.display) };
    assert_eq!(unsafe { cardinal_property(conn, xid, "_NET_WM_WINDOW_OPACITY") }, None);
    send(&mut peer, Opcode::Opacity, 2, top, 0u32.to_le_bytes().to_vec()); ack(&mut peer, &mut backend, &mut transport, 2);
    assert_eq!(unsafe { cardinal_property(conn, xid, "_NET_WM_WINDOW_OPACITY") }, Some(vec![0]));
    send(&mut peer, Opcode::Opacity, 3, top, 0x8080_8080u32.to_le_bytes().to_vec()); ack(&mut peer, &mut backend, &mut transport, 3);
    assert_eq!(unsafe { cardinal_property(conn, xid, "_NET_WM_WINDOW_OPACITY") }, Some(vec![0x8080_8080]));
    send(&mut peer, Opcode::Opacity, 4, top, syscall::nt_compositor::OPAQUE.to_le_bytes().to_vec()); ack(&mut peer, &mut backend, &mut transport, 4);
    assert_eq!(unsafe { cardinal_property(conn, xid, "_NET_WM_WINDOW_OPACITY") }, None);
    unsafe { ffi::xcb_disconnect(conn); }
}

/// A managed top level's state record becomes its `_MOTIF_WM_HINTS`
/// decorations and, before it maps, its `_NET_WM_STATE` property: a
/// screen-sized popup asks for fullscreen and no decorations.
#[test]
fn a_wm_state_record_sets_the_motif_hints_and_the_unmapped_net_wm_state() {
    use syscall::nt_compositor::wm_state::{WmState, FULLSCREEN, MWM_HINTS_DECORATIONS};
    let server = xvfb();
    let mut backend = Backend::connect(Some(&server.display)).unwrap();
    backend.seed_test_ewmh();
    let (mut peer, bridge) = UnixStream::pair().unwrap();
    let mut transport = StreamTransport::from_stream(bridge).unwrap();
    let top = 0xb3u64;
    // WS_OVERLAPPEDWINDOW: managed at creation.
    let mut create = rect(0, 0, 64, 64);
    create.extend_from_slice(&0u64.to_le_bytes()); create.extend_from_slice(&0x00cf_0000u32.to_le_bytes()); create.extend_from_slice(&0u32.to_le_bytes());
    send(&mut peer, Opcode::Create, 1, top, create); ack(&mut peer, &mut backend, &mut transport, 1);
    let xid = backend.xid_for(top as u32).unwrap();
    let (conn, _) = unsafe { connect(&server.display) };
    send(&mut peer, Opcode::WmState, 2, top, WmState { state: FULLSCREEN, decorations: 0 }.encode().to_vec()); ack(&mut peer, &mut backend, &mut transport, 2);
    assert_eq!(unsafe { cardinal_property(conn, xid, "_MOTIF_WM_HINTS") }, Some(vec![MWM_HINTS_DECORATIONS, 0, 0, 0, 0]));
    let fullscreen = unsafe { cardinal_property(conn, xid, "_NET_WM_STATE") }.unwrap();
    assert_eq!(fullscreen.len(), 1, "one state member: fullscreen");
    send(&mut peer, Opcode::WmState, 3, top, WmState { state: 0, decorations: 0x0a }.encode().to_vec()); ack(&mut peer, &mut backend, &mut transport, 3);
    assert_eq!(unsafe { cardinal_property(conn, xid, "_MOTIF_WM_HINTS") }, Some(vec![MWM_HINTS_DECORATIONS, 0, 0x0a, 0, 0]));
    assert_eq!(unsafe { cardinal_property(conn, xid, "_NET_WM_STATE") }, Some(vec![]));
    unsafe { ffi::xcb_disconnect(conn); }
}
