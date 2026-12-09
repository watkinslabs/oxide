// vmmouse protocol over a synthetic backdoor device.
extern crate std;
use std::{collections::VecDeque, vec::Vec};

use super::*;

/// Backdoor model: absent (unclaimed port), or a device with a word queue.
struct FakeDevice {
    present: bool,
    version_word: u32,
    enabled: bool,
    absolute: bool,
    restricted: bool,
    queue: VecDeque<u32>,
    status_override: Option<u32>,
    calls: Vec<(u32, u32)>,
}

impl FakeDevice {
    fn new(present: bool) -> Self {
        Self { present, version_word: VERSION_ID, enabled: false, absolute: false, restricted: false,
               queue: VecDeque::new(), status_override: None, calls: Vec::new() }
    }
    fn push_packet(&mut self, words: [u32; 4]) { self.queue.extend(words); }
}

impl Backdoor for FakeDevice {
    fn call(&mut self, cmd: u32, in1: u32) -> HypercallRegs {
        self.calls.push((cmd, in1));
        // Unclaimed port: `in` reads all-ones, the other registers keep inputs.
        if !self.present { return HypercallRegs { eax: u32::MAX, ebx: in1, ecx: cmd, edx: 0 }; }
        let mut r = HypercallRegs::default();
        match (cmd, in1) {
            (CMD_GETVERSION, _) => { r.eax = 6; r.ebx = MAGIC; }
            (CMD_ABSPOINTER_COMMAND, SUB_ENABLE) => { self.enabled = true; self.queue.clear(); self.queue.push_back(self.version_word); }
            (CMD_ABSPOINTER_COMMAND, SUB_DISABLE) => { self.enabled = false; self.queue.clear(); }
            (CMD_ABSPOINTER_COMMAND, SUB_REQUEST_ABSOLUTE) => self.absolute = true,
            (CMD_ABSPOINTER_RESTRICT, RESTRICT_CPL0) => self.restricted = true,
            (CMD_ABSPOINTER_STATUS, _) => {
                r.eax = self.status_override.unwrap_or(if self.enabled { self.queue.len() as u32 } else { STATUS_ERROR });
            }
            (CMD_ABSPOINTER_DATA, n) => {
                let mut words = [0u32; 4];
                for w in words.iter_mut().take(n as usize) { *w = self.queue.pop_front().unwrap_or(0); }
                r = HypercallRegs { eax: words[0], ebx: words[1], ecx: words[2], edx: words[3] };
            }
            _ => {}
        }
        r
    }
}

#[test]
fn detect_needs_supported_hypervisor_and_magic_reply() {
    assert_eq!(detect(&mut FakeDevice::new(true), HyperType::Kvm), Some(6));
    assert_eq!(detect(&mut FakeDevice::new(true), HyperType::Vmware), Some(6));
    // Absent port: the probe falls back to plain PS/2.
    assert_eq!(detect(&mut FakeDevice::new(false), HyperType::Kvm), None);
    // Bare metal never touches the port.
    let mut dev = FakeDevice::new(true);
    assert_eq!(detect(&mut dev, HyperType::Native), None);
    assert!(dev.calls.is_empty());
}

#[test]
fn enable_requests_absolute_after_version_check() {
    let mut dev = FakeDevice::new(true);
    assert!(enable(&mut dev));
    assert!(dev.enabled && dev.absolute && dev.restricted);
    assert_eq!(dev.calls, [
        (CMD_ABSPOINTER_COMMAND, SUB_ENABLE), (CMD_ABSPOINTER_STATUS, 0), (CMD_ABSPOINTER_DATA, 1),
        (CMD_ABSPOINTER_RESTRICT, RESTRICT_CPL0), (CMD_ABSPOINTER_COMMAND, SUB_REQUEST_ABSOLUTE),
    ]);
}

#[test]
fn enable_fails_and_disables_on_wrong_version() {
    let mut dev = FakeDevice::new(true);
    dev.version_word = 0x1234;
    assert!(!enable(&mut dev));
    assert!(!dev.enabled && !dev.absolute);
    assert_eq!(dev.calls.last(), Some(&(CMD_ABSPOINTER_STATUS, 0)));
    // An absent device never reports a queued version word.
    let mut absent = FakeDevice::new(true);
    absent.status_override = Some(0);
    assert!(!enable(&mut absent));
    assert!(!absent.absolute);
}

#[test]
fn disable_confirms_via_error_status() {
    let mut dev = FakeDevice::new(true);
    assert!(enable(&mut dev));
    assert!(disable(&mut dev));
    assert!(!dev.enabled);
    let mut stuck = FakeDevice::new(true);
    stuck.status_override = Some(0);
    assert!(!disable(&mut stuck));
}

#[test]
fn decode_absolute_relative_wheel_and_buttons() {
    let abs = decode(HypercallRegs { eax: LEFT_BUTTON | MIDDLE_BUTTON, ebx: 0x8000, ecx: 0xffff, edx: 0xff });
    assert_eq!(abs.motion, Motion::Abs { x: 0x8000, y: 0xffff });
    assert_eq!((abs.left, abs.right, abs.middle, abs.wheel), (true, false, true, 1));
    let rel = decode(HypercallRegs { eax: RELATIVE_PACKET | RIGHT_BUTTON, ebx: (-3i32) as u32, ecx: 5, edx: 2 });
    assert_eq!(rel.motion, Motion::Rel { dx: -3, dy: -5 });
    assert_eq!((rel.left, rel.right, rel.middle, rel.wheel), (false, true, false, -2));
}

#[test]
fn drain_reports_each_queued_packet_then_stops() {
    let mut dev = FakeDevice::new(true);
    assert!(enable(&mut dev));
    dev.push_packet([LEFT_BUTTON, 100, 200, 0]);
    dev.push_packet([0, 300, 400, 0]);
    let mut seen = Vec::new();
    assert_eq!(drain(&mut dev, |e| seen.push(e)), Ok(()));
    assert_eq!(seen.iter().map(|e| e.motion).collect::<Vec<_>>(),
               [Motion::Abs { x: 100, y: 200 }, Motion::Abs { x: 300, y: 400 }]);
    assert!(seen[0].left && !seen[1].left);
    assert!(dev.queue.is_empty());
}

#[test]
fn drain_rejects_error_status_and_partial_packets() {
    let mut dev = FakeDevice::new(true);
    assert_eq!(drain(&mut dev, |_| panic!("disabled device yields no packet")), Err(BadData));
    assert!(enable(&mut dev));
    dev.queue.extend([1, 2, 3]);
    assert_eq!(drain(&mut dev, |_| panic!("partial packet must not decode")), Err(BadData));
}

#[test]
fn drain_is_bounded_per_notification() {
    let mut dev = FakeDevice::new(true);
    assert!(enable(&mut dev));
    for i in 0..(DRAIN_BUDGET + 5) { dev.push_packet([0, i, i, 0]); }
    let mut n = 0u32;
    assert_eq!(drain(&mut dev, |_| n += 1), Ok(()));
    assert_eq!(n, DRAIN_BUDGET);
    assert_eq!(dev.queue.len() as u32, 5 * PACKET_WORDS);
}

#[test]
fn held_buttons_release_on_the_device_that_pressed_them() {
    let abs = Motion::Abs { x: 0, y: 0 };
    let rel = Motion::Rel { dx: 0, dy: 0 };
    assert_eq!(button_target(false, false, abs), Target::Abs);
    assert_eq!(button_target(false, false, rel), Target::Rel);
    assert_eq!(button_target(true, false, rel), Target::Abs);
    assert_eq!(button_target(false, true, abs), Target::Rel);
}
