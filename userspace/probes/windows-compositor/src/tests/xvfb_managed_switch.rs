//! A bare popup is created override-redirect; activating it, or making it
//! fullscreen, hands it to the window manager (the attribute the server holds
//! turns off) and a mapped one is mapped again for the manager to take.

use std::time::{Duration, Instant};

use crate::styles::{WS_POPUP, WS_VISIBLE};
use crate::xvfb_harness::{connect, override_redirect, xvfb};
use crate::{ffi, Backend, BridgeCommand, Frame, Rect};
use syscall::nt_compositor::wm_state::{WmState, FULLSCREEN};

const VIEWABLE: u8 = 2;

unsafe fn map_state(conn: *mut ffi::Connection, xid: ffi::Window) -> u8 {
    let reply = ffi::xcb_get_window_attributes_reply(conn, ffi::xcb_get_window_attributes(conn, xid), std::ptr::null_mut());
    assert!(!reply.is_null());
    let state = (*reply).map_state; libc::free(reply as *mut _); state
}

fn shown_popup(backend: &mut Backend, hwnd: u32) {
    let whole = Rect { left: 0, top: 0, right: 320, bottom: 240 };
    backend.handle_command(BridgeCommand::Create { hwnd, title: Vec::new(), rect: whole, parent: 0, style: WS_POPUP | WS_VISIBLE, ex_style: 0 }).unwrap();
    backend.handle_command(BridgeCommand::Show { hwnd }).unwrap();
    backend.handle_command(BridgeCommand::Frame { hwnd, frame: Frame::new(320, 240, 320, vec![0x0020_6040; 320 * 240], whole).unwrap() }).unwrap();
    backend.handle_command(BridgeCommand::Commit { hwnd }).unwrap();
}

/// Run the backend until `xid` is viewable again. # C: O(wait)
fn settle(backend: &mut Backend, conn: *mut ffi::Connection, xid: ffi::Window) -> u8 {
    let end = Instant::now() + Duration::from_millis(500);
    loop {
        backend.flush();
        while backend.poll_event().is_some() {}
        let state = unsafe { map_state(conn, xid) };
        if state == VIEWABLE || Instant::now() > end { return state; }
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn an_activated_or_fullscreen_bare_popup_becomes_managed() {
    let server = xvfb();
    let mut backend = Backend::connect(Some(&server.display)).unwrap();
    let (conn, _) = unsafe { connect(&server.display) };
    let (activated, fullscreen, quiet) = (0xa1u32, 0xa2u32, 0xa3u32);
    for hwnd in [activated, fullscreen, quiet] { shown_popup(&mut backend, hwnd); }
    let xid = |backend: &Backend, hwnd| backend.xid_for(hwnd).unwrap();
    for hwnd in [activated, fullscreen, quiet] {
        let x = xid(&backend, hwnd);
        assert_eq!(settle(&mut backend, conn, x), VIEWABLE);
        assert!(unsafe { override_redirect(conn, xid(&backend, hwnd)) }, "a bare popup starts unmanaged");
    }
    backend.handle_command(BridgeCommand::Position { hwnd: activated, insertion: None, activate: true }).unwrap();
    backend.handle_command(BridgeCommand::SetWmState { hwnd: fullscreen, state: WmState { state: FULLSCREEN, decorations: 0 } }).unwrap();
    backend.handle_command(BridgeCommand::Position { hwnd: quiet, insertion: None, activate: false }).unwrap();
    for hwnd in [activated, fullscreen] {
        assert!(!unsafe { override_redirect(conn, xid(&backend, hwnd)) }, "an activated or fullscreen popup is the manager's");
        let x = xid(&backend, hwnd);
        assert_eq!(settle(&mut backend, conn, x), VIEWABLE, "and is mapped again for it");
    }
    assert!(unsafe { override_redirect(conn, xid(&backend, quiet)) }, "a popup neither activated nor fullscreen stays unmanaged");
    unsafe { ffi::xcb_disconnect(conn); }
}
