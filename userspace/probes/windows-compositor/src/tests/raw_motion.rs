use super::*;

fn fp(value: f64) -> [u8; 8] {
    let integral = value.floor();
    let fraction = ((value - integral) * 4_294_967_296.0) as u32;
    let mut out = [0u8; 8];
    out[..4].copy_from_slice(&(integral as i32).to_ne_bytes());
    out[4..].copy_from_slice(&fraction.to_ne_bytes());
    out
}

/// A raw motion event as the X library hands it over.
fn raw_event(opcode: u8, sourceid: u16, axes: &[(usize, f64, f64)]) -> Vec<u8> {
    let mut bytes = vec![0u8; GENERIC_EVENT_HEADER];
    bytes[0] = ffi::GENERIC_EVENT; bytes[1] = opcode;
    bytes[8..10].copy_from_slice(&ffi::XI_RAW_MOTION.to_ne_bytes());
    bytes[20..22].copy_from_slice(&sourceid.to_ne_bytes());
    bytes[22..24].copy_from_slice(&1u16.to_ne_bytes());
    let mask = axes.iter().fold(0u32, |mask, (axis, _, _)| mask | 1 << axis);
    bytes.extend_from_slice(&mask.to_ne_bytes());
    for (_, value, _) in axes { bytes.extend_from_slice(&fp(*value)); }
    for (_, _, raw) in axes { bytes.extend_from_slice(&fp(*raw)); }
    bytes
}

#[test]
fn a_raw_motion_event_yields_both_axes_as_value_and_raw_value() {
    let axes = decode_raw_motion(&raw_event(131, 9, &[(0, 3.5, 2.0), (1, -1.25, -1.0)]), 131).unwrap();
    assert_eq!(axes.sourceid, 9);
    assert_eq!(axes.x, Some((3.5, 2.0)));
    assert_eq!(axes.y, Some((-1.25, -1.0)));
}

#[test]
fn an_axis_the_mask_leaves_unset_is_absent_and_other_axes_are_skipped() {
    let axes = decode_raw_motion(&raw_event(131, 9, &[(1, 4.0, 4.0), (3, 7.0, 7.0)]), 131).unwrap();
    assert_eq!(axes.x, None);
    assert_eq!(axes.y, Some((4.0, 4.0)));
}

#[test]
fn another_extension_or_event_type_is_not_raw_motion() {
    let event = raw_event(131, 9, &[(0, 1.0, 1.0)]);
    assert!(decode_raw_motion(&event, 132).is_none());
    let mut other = event.clone(); other[8] = 15;
    assert!(decode_raw_motion(&other, 131).is_none());
}

#[test]
fn fractions_carry_into_the_next_event_and_round_to_whole_pixels() {
    let mut accumulator = MotionAccumulator::default();
    let half = RawAxes { deviceid: 0, sourceid: 0, x: Some((0.4, 0.6)), y: None };
    assert_eq!(accumulator.feed(half), (0, 0, 1, 0));
    assert_eq!(accumulator.feed(half), (1, 0, 0, 0));
    assert_eq!(accumulator.feed(RawAxes { deviceid: 0, sourceid: 0, x: None, y: Some((-2.0, -3.0)) }), (0, -2, 0, -3));
}

fn device(id: u16, kind: u16, modes: &[(u16, u8)]) -> Vec<u8> {
    let name = b"dev";
    let mut out = Vec::new();
    for word in [id, kind, 0, modes.len() as u16, name.len() as u16] { out.extend_from_slice(&word.to_ne_bytes()); }
    out.extend_from_slice(&[1, 0]);
    out.extend_from_slice(name); out.push(0);
    for (number, mode) in modes {
        let mut class = vec![0u8; 44];
        class[0..2].copy_from_slice(&ffi::XI_VALUATOR_CLASS.to_ne_bytes());
        class[2..4].copy_from_slice(&11u16.to_ne_bytes());
        class[6..8].copy_from_slice(&number.to_ne_bytes());
        class[40] = *mode;
        out.extend_from_slice(&class);
    }
    out
}

#[test]
fn only_slave_pointers_whose_two_axes_are_relative_supply_motion() {
    const ABSOLUTE: u8 = 1;
    let mut reply = vec![0u8; 32];
    reply[8..10].copy_from_slice(&3u16.to_ne_bytes());
    reply.extend(device(2, 1, &[(0, ffi::XI_MODE_RELATIVE), (1, ffi::XI_MODE_RELATIVE)]));
    reply.extend(device(6, ffi::XI_SLAVE_POINTER, &[(0, ABSOLUTE), (1, ABSOLUTE)]));
    reply.extend(device(7, ffi::XI_SLAVE_POINTER, &[(0, ffi::XI_MODE_RELATIVE), (1, ffi::XI_MODE_RELATIVE)]));
    assert_eq!(relative_pointers(&reply), vec![7]);
}
