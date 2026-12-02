//! A dialog the window manager maps after its first frame reaches the screen
//! whole: read back from a real server after every event the backend handles,
//! with a manager that holds map requests as a desktop's does. The frame put
//! while the request was held is gone, so the server's exposure is the only
//! way the pixels return; answering it band by band and child by child shows
//! the dialog in pieces with its controls black (empty storage under a child
//! window that has no background of its own).

use std::ptr;
use std::time::{Duration, Instant};

use crate::ffi;
use crate::protocol::Frame;
use crate::styles::{WS_CAPTION, WS_CHILD, WS_POPUP, WS_SYSMENU, WS_VISIBLE};
use crate::xvfb_harness::{connect, xvfb};
use crate::{Backend, BridgeCommand, Rect};

const FACE: u32 = 0x00f5_f5f5;
const MAP_REQUEST: u8 = 20;
const AT: Rect = Rect { left: 40, top: 30, right: 140, bottom: 90 };
/// Backend polls after the grant; each handles at most one server event.
const POLLS: usize = 200;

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

/// Grant every map request held on `wm`'s root. Returns how many it granted.
unsafe fn grant_maps(wm: *mut ffi::Connection) -> usize {
    let mut granted = 0;
    loop {
        let raw = ffi::xcb_poll_for_event(wm);
        if raw.is_null() { break; }
        let bytes = std::slice::from_raw_parts(raw as *const u8, 32);
        if bytes[0] & 0x7f == MAP_REQUEST { ffi::xcb_map_window(wm, u32::from_ne_bytes(bytes[8..12].try_into().unwrap())); granted += 1; }
        libc::free(raw as *mut _);
    }
    ffi::xcb_flush(wm); granted
}

/// Controls exist, visible, before the dialog is shown; its first frame (the
/// face, painted across its children) maps it, and the manager grants the
/// map later. From the first pixel of that frame on screen, every pixel of
/// the dialog - control areas included - is the frame.
#[test]
fn a_managed_dialog_is_restored_whole_never_in_pieces() {
    let server = xvfb();
    let (wm, root) = unsafe { connect(&server.display) };
    let redirect = ffi::SUBSTRUCTURE_REDIRECT;
    unsafe { ffi::xcb_change_window_attributes(wm, root, ffi::CW_EVENT_MASK, &redirect); ffi::xcb_flush(wm); }
    let mut backend = Backend::connect(Some(&server.display)).unwrap();
    backend.handle_command(BridgeCommand::Create { hwnd: 1, title: Vec::new(), rect: AT, parent: 0, style: WS_POPUP | WS_CAPTION | WS_SYSMENU, ex_style: 0 }).unwrap();
    let controls = [Rect { left: 5, top: 5, right: 45, bottom: 20 }, Rect { left: 50, top: 30, right: 95, bottom: 55 }, Rect { left: 5, top: 30, right: 45, bottom: 45 }];
    for (index, rect) in controls.iter().enumerate() {
        backend.handle_command(BridgeCommand::Create { hwnd: 2 + index as u32, title: Vec::new(), rect: *rect, parent: 1, style: WS_CHILD | WS_VISIBLE, ex_style: 0 }).unwrap();
    }
    backend.handle_command(BridgeCommand::Show { hwnd: 1 }).unwrap();
    let whole = Rect { left: 0, top: 0, right: 100, bottom: 60 };
    backend.handle_command(BridgeCommand::Frame { hwnd: 1, frame: Frame::new(100, 60, 100, vec![FACE; 6000], whole).unwrap() }).unwrap();
    backend.flush();
    for _ in 0..20 { while backend.poll_event().is_some() {} std::thread::sleep(Duration::from_millis(1)); }
    let deadline = Instant::now() + Duration::from_secs(2);
    while unsafe { grant_maps(wm) } == 0 { assert!(Instant::now() < deadline, "the first frame asks the manager to map the dialog"); std::thread::sleep(Duration::from_millis(1)); }
    let mut shown = false;
    for poll in 0..POLLS {
        let _ = backend.poll_event();
        let pixels = unsafe { root_pixels(wm, root, AT) };
        shown |= pixels.contains(&FACE);
        if shown {
            let wrong: Vec<(usize, usize)> = pixels.iter().enumerate().filter(|(_, p)| **p != FACE).map(|(i, _)| (i % 100, i / 100)).collect();
            assert!(wrong.is_empty(), "poll {poll}: dialog on screen in pieces, {} pixels not its frame (first at {:?})", wrong.len(), wrong.first());
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    assert!(shown, "the dialog never reached the screen");
    unsafe { ffi::xcb_disconnect(wm); }
}
