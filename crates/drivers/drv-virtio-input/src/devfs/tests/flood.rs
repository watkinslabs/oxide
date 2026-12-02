// Key burst while the reader is not reading (KI-1248), driven through the
// input core, the evdev handler, read(2) and EVIOCGKEY. A keyboard frame holds
// eight values, so each client ring has 64 slots and holds 63 events: a burst
// that fits arrives whole and in order; a larger one leaves SYN_DROPPED, the
// newest events, and an EVIOCGKEY state that reports exactly the held keys.

use alloc::vec::Vec;

use super::*;
use crate::devfs::handle_evdev_ioctl;
use crate::evdev_queue::INPUT_EVENT_BYTES;

const KEY_LEFTALT: u16 = 56;
const FIRST_KEY: u16 = 2;
const KEYBOARD_RING_SLOTS: usize = 64;
const EVENTS_PER_KEY: usize = 4;
const FITTING_KEYS: usize = (KEYBOARD_RING_SLOTS - 1) / EVENTS_PER_KEY;
const FLOOD_KEYS: usize = 40;
const EVENT_TYPE_OFF: usize = core::mem::size_of::<u64>() * 2;

fn record(bytes: &[u8], index: usize) -> (u16, u16, i32) {
    let at = index * INPUT_EVENT_BYTES + EVENT_TYPE_OFF;
    (
        u16::from_le_bytes(bytes[at..at + 2].try_into().unwrap()),
        u16::from_le_bytes(bytes[at + 2..at + 4].try_into().unwrap()),
        i32::from_le_bytes(bytes[at + 4..at + 8].try_into().unwrap()),
    )
}

fn keyboard(platform_id: u32) -> input::DeviceHandle {
    crate::devfs::init();
    let mut model = input::VirtioInputDev::empty_platform_boxed(platform_id);
    model.ev_bits[0] |= 1 << crate::EV_KEY;
    for code in (FIRST_KEY..FIRST_KEY + FLOOD_KEYS as u16).chain([KEY_LEFTALT]) {
        model.key_bits.bits[code as usize / 8] |= 1 << (code % 8);
    }
    input::install_and_publish_handle(model).expect("install keyboard")
}

fn tap(dev: &input::DeviceHandle, code: u16) {
    for state in [1, 0] {
        assert!(dev.report(crate::EV_KEY, code, state));
        assert!(dev.report(crate::EV_SYN, crate::SYN_REPORT, 0));
    }
}

fn drain(file: &vfs::FileRef) -> Vec<(u16, u16, i32)> {
    let mut out = Vec::new();
    let mut bytes = [0u8; INPUT_EVENT_BYTES * KEYBOARD_RING_SLOTS];
    while let Ok(len) = file.read(&mut bytes) {
        out.extend((0..len / INPUT_EVENT_BYTES).map(|index| record(&bytes, index)));
    }
    out
}

fn retire(dev: input::DeviceHandle, file: vfs::FileRef) {
    vfs::file::fput_close_sync(file);
    dev.disconnect();
    assert!(dev.unpublish_evdev());
    assert!(dev.remove().is_some());
}

#[test]
fn a_burst_that_fits_the_ring_arrives_whole_and_in_order() {
    let _serial = super::serialize();
    let dev = keyboard(0xf101);
    let file = test_file(dev.evdev_id);
    for code in FIRST_KEY..FIRST_KEY + FITTING_KEYS as u16 { tap(&dev, code); }

    let events = drain(&file);
    assert_eq!(events.len(), FITTING_KEYS * EVENTS_PER_KEY);
    for (index, code) in (FIRST_KEY..FIRST_KEY + FITTING_KEYS as u16).enumerate() {
        let at = index * EVENTS_PER_KEY;
        assert_eq!(&events[at..at + EVENTS_PER_KEY], &[
            (crate::EV_KEY, code, 1), (crate::EV_SYN, crate::SYN_REPORT, 0),
            (crate::EV_KEY, code, 0), (crate::EV_SYN, crate::SYN_REPORT, 0),
        ]);
    }
    retire(dev, file);
}

#[test]
fn a_flood_leaves_syn_dropped_newest_frames_and_true_key_state() {
    let _serial = super::serialize();
    let dev = keyboard(0xf102);
    let file = test_file(dev.evdev_id);
    assert!(dev.report(crate::EV_KEY, KEY_LEFTALT, 1));
    assert!(dev.report(crate::EV_SYN, crate::SYN_REPORT, 0));
    for code in FIRST_KEY..FIRST_KEY + FLOOD_KEYS as u16 { tap(&dev, code); }

    // The reader resynchronizes the way libevdev does: read the marker, then
    // query state, which also discards the queued values of that type.
    let mut first = [0u8; INPUT_EVENT_BYTES];
    assert_eq!(file.read(&mut first), Ok(INPUT_EVENT_BYTES));
    assert_eq!(record(&first, 0), (crate::EV_SYN, crate::SYN_DROPPED, 0));
    let mut state = [0u8; crate::EVDEV_STATE_BYTES];
    let request = evio_read(crate::EVIOCGKEY_NR as u32, state.len());
    assert!(handle_evdev_ioctl(&file, request, state.as_mut_ptr() as u64).is_some_and(|ret| ret > 0));
    let held: Vec<u16> = (0..state.len() * 8)
        .filter(|bit| state[bit / 8] & (1 << (bit % 8)) != 0).map(|bit| bit as u16).collect();
    assert_eq!(held, [KEY_LEFTALT], "only the held modifier is down");

    let rest = drain(&file);
    assert!(!rest.is_empty() && rest.len() < KEYBOARD_RING_SLOTS);
    assert!(rest.iter().all(|ev| *ev == (crate::EV_SYN, crate::SYN_REPORT, 0)),
        "key values were reconciled out; only frame reports remain: {rest:?}");
    retire(dev, file);
}

#[test]
fn without_a_state_query_the_flood_tail_is_the_newest_complete_frames() {
    let _serial = super::serialize();
    let dev = keyboard(0xf103);
    let file = test_file(dev.evdev_id);
    for code in FIRST_KEY..FIRST_KEY + FLOOD_KEYS as u16 { tap(&dev, code); }

    let events = drain(&file);
    assert_eq!(events[0], (crate::EV_SYN, crate::SYN_DROPPED, 0));
    assert!(events.len() < KEYBOARD_RING_SLOTS);
    let last = FIRST_KEY + FLOOD_KEYS as u16 - 1;
    assert_eq!(&events[events.len() - 4..], &[
        (crate::EV_KEY, last, 1), (crate::EV_SYN, crate::SYN_REPORT, 0),
        (crate::EV_KEY, last, 0), (crate::EV_SYN, crate::SYN_REPORT, 0),
    ]);
    retire(dev, file);
}
