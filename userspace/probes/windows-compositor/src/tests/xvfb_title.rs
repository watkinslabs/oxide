//! The window name a desktop shows, read back from the server on a second
//! connection: a Title record carrying the wire encoding of a window's wide
//! text becomes `_NET_WM_NAME` as that text's UTF-8, with `WM_NAME` beside it.

use std::ffi::CString;
use std::os::unix::net::UnixStream;
use std::ptr;

use syscall::nt_compositor::{title::encode_title, Opcode};
use crate::ffi;
use crate::xvfb_harness::{ack, connect, rect, send, xvfb};
use crate::{Backend, StreamTransport};

/// Any property's type and bytes, read whatever its type.
unsafe fn property(conn: *mut ffi::Connection, window: ffi::Window, name: Option<&str>, fixed: ffi::Atom) -> (ffi::Atom, Vec<u8>) {
    let mut error = ptr::null_mut();
    let atom = match name {
        Some(name) => {
            let name = CString::new(name).unwrap();
            let reply = ffi::xcb_intern_atom_reply(conn, ffi::xcb_intern_atom(conn, 0, name.as_bytes().len() as u16, name.as_ptr()), &mut error);
            assert!(!reply.is_null());
            let atom = (*reply).atom; libc::free(reply as *mut _); atom
        }
        None => fixed,
    };
    const ANY_PROPERTY_TYPE: ffi::Atom = 0;
    let reply = ffi::xcb_get_property_reply(conn, ffi::xcb_get_property(conn, 0, window, atom, ANY_PROPERTY_TYPE, 0, u32::MAX / 4), &mut error);
    assert!(!reply.is_null());
    let len = ffi::xcb_get_property_value_length(reply) as usize;
    let value = ((*reply).type_, std::slice::from_raw_parts(ffi::xcb_get_property_value(reply) as *const u8, len).to_vec());
    libc::free(reply as *mut _);
    value
}

unsafe fn utf8_string(conn: *mut ffi::Connection) -> ffi::Atom {
    let name = CString::new("UTF8_STRING").unwrap();
    let mut error = ptr::null_mut();
    let reply = ffi::xcb_intern_atom_reply(conn, ffi::xcb_intern_atom(conn, 0, name.as_bytes().len() as u16, name.as_ptr()), &mut error);
    assert!(!reply.is_null());
    let atom = (*reply).atom; libc::free(reply as *mut _); atom
}

#[test]
fn a_title_record_becomes_the_utf8_net_wm_name_of_the_window_text() {
    let server = xvfb();
    let mut backend = Backend::connect(Some(&server.display)).unwrap();
    backend.seed_test_ewmh();
    let (mut peer, bridge) = UnixStream::pair().unwrap();
    let mut transport = StreamTransport::from_stream(bridge).unwrap();
    let top = 0xc1u64;
    let mut create = rect(0, 0, 64, 64);
    create.extend_from_slice(&0u64.to_le_bytes()); create.extend_from_slice(&0u32.to_le_bytes()); create.extend_from_slice(&0u32.to_le_bytes());
    send(&mut peer, Opcode::Create, 1, top, create); ack(&mut peer, &mut backend, &mut transport, 1);
    let xid = backend.xid_for(top as u32).unwrap();
    let (conn, _) = unsafe { connect(&server.display) };
    let utf8 = unsafe { utf8_string(conn) };

    let cases = ["PuTTY Configuration", "Caf\u{e9} \u{20ac} \u{65e5}\u{672c} \u{1f600}"];
    for (index, text) in cases.iter().enumerate() {
        let wide: Vec<u16> = text.encode_utf16().collect();
        let sequence = 2 + index as u64;
        send(&mut peer, Opcode::Title, sequence, top, encode_title(&wide).unwrap()); ack(&mut peer, &mut backend, &mut transport, sequence);
        let (kind, name) = unsafe { property(conn, xid, Some("_NET_WM_NAME"), 0) };
        assert_eq!(kind, utf8, "{text}");
        assert_eq!(std::str::from_utf8(&name).unwrap(), *text);
        // The conventional name is single-byte when every character is
        // Latin-1, and UTF-8 otherwise; either way it spells the same text.
        let (kind, legacy) = unsafe { property(conn, xid, None, ffi::ATOM_WM_NAME) };
        if text.chars().all(|c| (c as u32) < 0x100) {
            assert_eq!(kind, ffi::ATOM_STRING, "{text}");
            assert_eq!(legacy, text.chars().map(|c| c as u8).collect::<Vec<u8>>());
        } else {
            assert_eq!(kind, utf8, "{text}");
            assert_eq!(std::str::from_utf8(&legacy).unwrap(), *text);
        }
    }
    unsafe { ffi::xcb_disconnect(conn); }
}
