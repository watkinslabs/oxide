//! A held key repeats as further presses carrying the previous-state bit and
//! ends with one release, as a Windows keyboard reports it; the display's own
//! auto-repeat never reaches the kernel as release and press pairs.

use std::process::Command;
use std::time::{Duration, Instant};

use crate::xvfb_harness::xvfb;
use crate::keyboard::KEY_PREVIOUS;
use crate::{Backend, BridgeCommand, BridgeEvent, Frame, InputEvent, Rect};

fn xdotool(display: &str, args: &[&str]) { assert!(Command::new("xdotool").args(args).env("DISPLAY", display).status().expect("xdotool").success()); }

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
fn a_held_key_repeats_as_presses_and_releases_once() {
    let server = xvfb();
    let mut backend = Backend::connect(Some(&server.display)).unwrap();
    let hwnd = 0x96u32;
    backend.handle_command(BridgeCommand::Create { hwnd, title: Vec::new(), rect: Rect { left: 0, top: 0, right: 200, bottom: 150 }, parent: 0, style: 0x1000_0000, ex_style: 0 }).unwrap();
    backend.handle_command(BridgeCommand::Show { hwnd }).unwrap();
    let whole = Rect { left: 0, top: 0, right: 200, bottom: 150 };
    backend.handle_command(BridgeCommand::Frame { hwnd, frame: Frame::new(200, 150, 200, vec![0x0020_4060; 200 * 150], whole).unwrap() }).unwrap();
    backend.handle_command(BridgeCommand::Commit { hwnd }).unwrap();
    xdotool(&server.display, &["mousemove", "100", "75"]);
    drain(&mut backend, Duration::from_millis(200));
    // Past the display's repeat delay, so the key repeats several times.
    xdotool(&server.display, &["keydown", "a"]);
    let mut events = drain(&mut backend, Duration::from_millis(1500));
    xdotool(&server.display, &["keyup", "a"]);
    events.extend(drain(&mut backend, Duration::from_millis(200)));
    let keys: Vec<(bool, u32)> = events.iter().filter_map(|event| match event {
        BridgeEvent::Input(InputEvent::Scan { hwnd: target, press, scan: 0x1e, modifiers, .. }) if *target == hwnd => Some((*press, *modifiers)),
        _ => None,
    }).collect();
    let presses = keys.iter().filter(|(press, _)| *press).count();
    assert!(presses >= 3, "the held key repeats: {keys:?}");
    assert_eq!(keys.iter().filter(|(press, _)| !*press).count(), 1, "one release, when the key goes up: {keys:?}");
    assert_eq!(keys.last().map(|(press, _)| *press), Some(false), "the release ends the stream: {keys:?}");
    assert_eq!(keys[0].1 & KEY_PREVIOUS, 0, "the first press finds the key up: {keys:?}");
    assert!(keys[1..presses].iter().all(|(press, modifiers)| *press && modifiers & KEY_PREVIOUS != 0), "every repeat finds the key down: {keys:?}");
}
