//! An extended-frame band, read back from a real server: inside the band the
//! pixels a window left clear (GDI black, alpha zero) show the frame material
//! for its focus state, its opaque pixels show themselves, and nothing outside
//! the band changes. Withdrawing the band restores the window's own pixels.

use std::os::unix::net::UnixStream;
use std::ptr;

use syscall::nt_compositor::{self as wire, extended_frame::ExtendedFrame, Opcode};
use crate::ffi;
use crate::frame_material::{ACTIVE_MATERIAL, INACTIVE_MATERIAL};
use crate::xvfb_harness::{ack, connect, rect, send, xvfb};
use crate::{Backend, Rect, StreamTransport};

const W: u32 = 40;
const H: u32 = 30;
const BAND: u32 = 10;
const TOP: u64 = 0xb1;
const GDI_BLACK: u32 = 0x0000_0000;
const OPAQUE: u32 = 0xff11_2233;
const BODY: u32 = 0x0044_5566;
const PATCH: Rect = Rect { left: 5, top: 2, right: 8, bottom: 4 };

fn frame(damage: Rect, colour: u32) -> Vec<u8> {
    let row = (damage.right - damage.left) as u32;
    let mut payload = Vec::new();
    for word in [W, H, row * 4, wire::PIXEL_BGRA8888] { payload.extend_from_slice(&word.to_le_bytes()); }
    payload.extend_from_slice(&wire::Damage { left: damage.left, top: damage.top, right: damage.right, bottom: damage.bottom }.encode());
    for _ in 0..row * (damage.bottom - damage.top) as u32 { payload.extend_from_slice(&colour.to_le_bytes()); }
    payload
}

unsafe fn displayed(conn: *mut ffi::Connection, xid: ffi::Window) -> Vec<u32> {
    let mut error = ptr::null_mut();
    let reply = ffi::xcb_get_image_reply(conn, ffi::xcb_get_image(conn, ffi::IMAGE_FORMAT_Z_PIXMAP, xid, 0, 0, W as u16, H as u16, u32::MAX), &mut error);
    assert!(!reply.is_null());
    let data = std::slice::from_raw_parts(ffi::xcb_get_image_data(reply), ffi::xcb_get_image_data_length(reply) as usize);
    let pixels = data.chunks_exact(4).map(|v| u32::from_le_bytes(v.try_into().unwrap()) & 0x00ff_ffff).collect();
    libc::free(reply as *mut _);
    pixels
}

/// What each pixel should show with the band in place over `material`.
fn expected(material: Option<u32>) -> Vec<u32> {
    (0..H).flat_map(|y| (0..W).map(move |x| (x, y))).map(|(x, y)| {
        let patch = (x as i32) >= PATCH.left && (x as i32) < PATCH.right && (y as i32) >= PATCH.top && (y as i32) < PATCH.bottom;
        if patch { OPAQUE & 0x00ff_ffff } else if y < BAND { material.unwrap_or(GDI_BLACK) } else { BODY }
    }).collect()
}

#[test]
fn a_band_shows_frame_material_behind_clear_pixels_and_keeps_opaque_ones() {
    let server = xvfb();
    let mut backend = Backend::connect(Some(&server.display)).unwrap();
    backend.seed_test_ewmh();
    let (mut peer, bridge) = UnixStream::pair().unwrap();
    let mut transport = StreamTransport::from_stream(bridge).unwrap();
    let mut create = rect(0, 0, W, H);
    create.extend_from_slice(&0u64.to_le_bytes()); create.extend_from_slice(&0u32.to_le_bytes()); create.extend_from_slice(&0u32.to_le_bytes());
    let mut seq = 0;
    let mut step = |peer: &mut UnixStream, backend: &mut Backend, opcode: Opcode, payload: Vec<u8>| {
        seq += 1; send(peer, opcode, seq, TOP, payload); ack(peer, backend, &mut transport, seq);
    };
    step(&mut peer, &mut backend, Opcode::Create, create);
    step(&mut peer, &mut backend, Opcode::Visibility, 1u32.to_le_bytes().to_vec());
    step(&mut peer, &mut backend, Opcode::Frame, frame(Rect { left: 0, top: 0, right: W as i32, bottom: BAND as i32 }, GDI_BLACK));
    step(&mut peer, &mut backend, Opcode::Frame, frame(Rect { left: 0, top: BAND as i32, right: W as i32, bottom: H as i32 }, BODY));
    step(&mut peer, &mut backend, Opcode::Frame, frame(PATCH, OPAQUE));
    let xid = backend.xid_for(TOP as u32).unwrap();
    let (conn, _) = unsafe { connect(&server.display) };
    backend.flush();
    assert_eq!(unsafe { displayed(conn, xid) }, expected(None), "no band: the window's own pixels");

    let band = ExtendedFrame::Band { left: 0, top: BAND, right: 0, bottom: 0 };
    step(&mut peer, &mut backend, Opcode::ExtendedFrame, band.encode());
    backend.flush();
    assert_eq!(unsafe { displayed(conn, xid) }, expected(Some(INACTIVE_MATERIAL)), "unfocused band");

    backend.note_frame_active(TOP as u32, true);
    backend.flush();
    assert_eq!(unsafe { displayed(conn, xid) }, expected(Some(ACTIVE_MATERIAL)), "focused band");

    // A later frame inside the band is composed as it lands.
    step(&mut peer, &mut backend, Opcode::Frame, frame(Rect { left: 0, top: 0, right: W as i32, bottom: 1 }, GDI_BLACK));
    backend.flush();
    assert_eq!(unsafe { displayed(conn, xid) }, expected(Some(ACTIVE_MATERIAL)), "frame landing in the band");

    step(&mut peer, &mut backend, Opcode::ExtendedFrame, ExtendedFrame::None.encode());
    backend.flush();
    assert_eq!(unsafe { displayed(conn, xid) }, expected(None), "band withdrawn");
    unsafe { ffi::xcb_disconnect(conn); }
}
