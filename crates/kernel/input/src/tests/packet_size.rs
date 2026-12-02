// Registration-time frame sizing: values-per-frame hint and the staged-value
// split it drives. A keyboard estimates 8 (report + 7 key/misc); a pointer adds
// one per absolute/relative axis; MT axes count once per slot.

use super::*;

const KEYBOARD_KEY: u32 = 0x00b1_0000;
const POINTER_KEY: u32 = 0x00b1_0010;
const MT_KEY: u32 = 0x00b1_0020;
const SPLIT_KEY: u32 = 0x00b1_0030;
const KEYBOARD_HINT: usize = 8;
const KEY_PRESSED: i32 = 1;
const SYNTHETIC_SYNC: i32 = 1;
const MT_LAST_SLOT: u32 = 9;
const ABS_MT_POSITION_X: u16 = 0x35;
const ABS_MT_POSITION_Y: u16 = 0x36;

fn hint_of(dev: alloc::boxed::Box<VirtioInputDev>) -> usize {
    let device_key = dev.device_key;
    let (_, evdev_id) = install(dev).expect("install sizing model");
    let hint = crate::device_handle(evdev_id).unwrap().hint_events_per_packet;
    assert_eq!(remove_device(device_key.virtio().unwrap()), Some(evdev_id));
    hint
}

#[test]
fn keyboard_pointer_and_multitouch_frame_hints() {
    let _serial = TEST_MUTEX.lock().unwrap_or_else(|err| err.into_inner());
    crate::registry::clear_devices_for_tests();

    let mut keyboard = VirtioInputDev::empty_boxed(key(KEYBOARD_KEY));
    advertise(&mut keyboard.ev_bits, crate::EV_KEY);
    advertise(&mut keyboard.key_bits.bits, TEST_KEY_CODE);
    assert_eq!(hint_of(keyboard), KEYBOARD_HINT);

    let mut pointer = VirtioInputDev::empty_boxed(key(POINTER_KEY));
    for ev in [crate::EV_KEY, crate::EV_ABS, crate::EV_REL] { advertise(&mut pointer.ev_bits, ev); }
    advertise(&mut pointer.key_bits.bits, crate::BTN_LEFT);
    for code in [crate::ABS_X, crate::ABS_Y] { advertise(&mut pointer.abs_bits.bits, code); }
    advertise(&mut pointer.rel_bits.bits, crate::REL_WHEEL);
    assert_eq!(hint_of(pointer), KEYBOARD_HINT + 2 + 1);

    let mut mt = VirtioInputDev::empty_boxed(key(MT_KEY));
    advertise(&mut mt.ev_bits, crate::EV_ABS);
    for code in [crate::ABS_X, crate::ABS_MT_SLOT, ABS_MT_POSITION_X, ABS_MT_POSITION_Y] {
        advertise(&mut mt.abs_bits.bits, code);
    }
    mt.abs_info[crate::ABS_MT_SLOT as usize] = Some(VirtioInputAbsInfo {
        min: 0, max: MT_LAST_SLOT, fuzz: 0, flat: 0, res: 0,
    });
    let slots = MT_LAST_SLOT as usize + 1;
    // report + one per slot, ABS_X once, three MT axes once per slot, key/misc.
    assert_eq!(hint_of(mt), (slots + 1) + 1 + 3 * slots + 7);
}

#[test]
fn a_frame_longer_than_the_hint_is_split_by_a_synthetic_report() {
    let _serial = TEST_MUTEX.lock().unwrap_or_else(|err| err.into_inner());
    crate::registry::clear_devices_for_tests();
    PUSHED_EVENTS.lock().unwrap_or_else(|err| err.into_inner()).clear();
    PACKET_LENGTHS.lock().unwrap_or_else(|err| err.into_inner()).clear();
    let device_key = key(SPLIT_KEY);
    let mut dev = VirtioInputDev::empty_boxed(device_key);
    advertise(&mut dev.ev_bits, crate::EV_SYN);
    advertise(&mut dev.ev_bits, crate::EV_KEY);
    let codes: std::vec::Vec<u16> = (1..=KEYBOARD_HINT as u16 + 1).collect();
    for code in codes.iter().copied() { advertise(&mut dev.key_bits.bits, code); }
    crate::set_evdev_hooks(EvdevHooks { register: None, unregister: None, push_packet: Some(record_packet) });
    let (_, evdev_id) = install(dev).expect("install split model");

    for code in codes.iter().copied() {
        assert!(crate::push_evdev_event(evdev_id, crate::EV_KEY, code, KEY_PRESSED));
    }
    assert!(crate::push_evdev_event(evdev_id, crate::EV_SYN, crate::SYN_REPORT, 0));

    assert_eq!(
        PACKET_LENGTHS.lock().unwrap_or_else(|err| err.into_inner()).as_slice(),
        &[KEYBOARD_HINT + 1, 2],
        "eight staged values close with a synthetic report; the ninth opens the next frame",
    );
    let events = PUSHED_EVENTS.lock().unwrap_or_else(|err| err.into_inner()).clone();
    assert_eq!(events[KEYBOARD_HINT], (evdev_id, crate::EV_SYN, crate::SYN_REPORT, SYNTHETIC_SYNC));
    assert_eq!(remove_device(device_key), Some(evdev_id));
}
