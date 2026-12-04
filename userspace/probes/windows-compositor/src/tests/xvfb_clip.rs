//! A cursor clip grabs and confines the pointer; while it holds, device
//! motion arrives as raw motion of the clipped window and core motion is
//! not reported; releasing it ends both.

use std::process::Command;
use std::time::{Duration, Instant};

use crate::xvfb_harness::xvfb;
use crate::{Backend, BridgeCommand, BridgeEvent, Frame, InputEvent, Rect};

fn xdotool(display: &str, args: &[&str]) { assert!(Command::new("xdotool").args(args).env("DISPLAY", display).status().expect("xdotool").success()); }

/// Every bridge event the backend produces within `wait`.
fn drain(backend: &mut Backend, wait: Duration) -> Vec<BridgeEvent> {
    let end = Instant::now() + wait;
    let mut events = Vec::new();
    while Instant::now() < end {
        backend.flush();
        while let Some(event) = backend.poll_event() { events.push(event); }
        std::thread::sleep(Duration::from_millis(10));
    }
    events
}

#[test]
fn a_clip_turns_device_motion_into_raw_motion_and_a_release_ends_it() {
    let server = xvfb();
    let mut backend = Backend::connect(Some(&server.display)).unwrap();
    let hwnd = 0x95u32;
    backend.handle_command(BridgeCommand::Create { hwnd, title: Vec::new(), rect: Rect { left: 20, top: 20, right: 220, bottom: 170 }, parent: 0, style: 0x1000_0000, ex_style: 0 }).unwrap();
    backend.handle_command(BridgeCommand::Show { hwnd }).unwrap();
    let whole = Rect { left: 0, top: 0, right: 200, bottom: 150 };
    backend.handle_command(BridgeCommand::Frame { hwnd, frame: Frame::new(200, 150, 200, vec![0x0020_4060; 200 * 150], whole).unwrap() }).unwrap();
    backend.handle_command(BridgeCommand::Commit { hwnd }).unwrap();
    xdotool(&server.display, &["mousemove", "120", "95"]);
    drain(&mut backend, Duration::from_millis(200));
    backend.handle_command(BridgeCommand::ClipCursor { hwnd, rect: Some(Rect { left: 120, top: 95, right: 121, bottom: 96 }) }).unwrap();
    xdotool(&server.display, &["mousemove_relative", "--", "7", "-3"]);
    let events = drain(&mut backend, Duration::from_millis(300));
    let (mut dx, mut dy) = (0, 0);
    for event in &events {
        if let BridgeEvent::Motion { hwnd: target, delta, raw } = event { assert_eq!(*target, hwnd); assert_eq!(delta, raw); dx += delta.0; dy += delta.1; }
    }
    assert_eq!((dx, dy), (7, -3), "confined device motion is reported as motion of the clipped window: {events:?}");
    assert!(!events.iter().any(|event| matches!(event, BridgeEvent::Input(InputEvent::Pointer { .. }))), "a confined pointer reports no core motion: {events:?}");
    backend.handle_command(BridgeCommand::ClipCursor { hwnd, rect: None }).unwrap();
    xdotool(&server.display, &["mousemove_relative", "--", "5", "5"]);
    let events = drain(&mut backend, Duration::from_millis(300));
    assert!(!events.iter().any(|event| matches!(event, BridgeEvent::Motion { .. })), "a released pointer reports no raw motion: {events:?}");
    assert!(events.iter().any(|event| matches!(event, BridgeEvent::Input(InputEvent::Pointer { .. }))), "a released pointer reports core motion again: {events:?}");
}

#[test]
fn a_clip_for_an_unknown_window_is_refused() {
    let server = xvfb();
    let mut backend = Backend::connect(Some(&server.display)).unwrap();
    assert!(backend.handle_command(BridgeCommand::ClipCursor { hwnd: 7, rect: Some(Rect { left: 0, top: 0, right: 1, bottom: 1 }) }).is_err());
}
