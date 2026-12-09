use super::*;
use crate::nt_native_gdi::{LogicalFace, VERSION};
extern crate alloc;
use alloc::vec::Vec;

fn request(kind: u32, flags: u32) -> QueryRequest {
    QueryRequest { version: VERSION, size: core::mem::size_of::<QueryRequest>() as u32, dc: 9, kind, flags,
        height: 20, width: 0, weight: 0, italic: 0, first: 0, count: 1, input: 0, output: 0x1000, table: 0, offset: 0,
        capacity: 0, reserved: 0, aux: 0, value: 0, aux_bytes: 0, reserved2: 0, face: LogicalFace::NONE }
}

fn words(values: &[i32]) -> Vec<u8> { values.iter().flat_map(|v| v.to_le_bytes()).collect() }
fn double(value: i32) -> i32 { value * 2 }

/// A context whose window is twice its viewport realizes the font at half
/// size; its integer ABC, integer widths and width-info bearings come back
/// doubled, its float forms multiplied, and the width-info's third word kept.
#[test]
fn device_answers_scale_back_to_logical_units() {
    let mut abc = words(&[1, 2, -1]);
    to_logical(&request(QUERY_ABC, ABC_INTEGER), &mut abc, double, 2.0);
    assert_eq!(abc, words(&[2, 4, -2]));
    let mut abcf: Vec<u8> = [0.5f32, 2.0, -1.0].iter().flat_map(|v| v.to_le_bytes()).collect();
    to_logical(&request(QUERY_ABC, 0), &mut abcf, double, 2.0);
    assert_eq!(abcf, [1.0f32, 4.0, -2.0].iter().flat_map(|v| v.to_le_bytes()).collect::<Vec<u8>>());
    for flags in [CHAR_WIDTH_INTEGER, CHAR_WIDTH_INDICES] {
        let mut widths = words(&[4, 9]);
        to_logical(&request(QUERY_CHAR_WIDTH, flags), &mut widths, double, 2.0);
        assert_eq!(widths, words(&[8, 18]));
    }
    let mut info = words(&[-1, -3, 7]);
    to_logical(&request(QUERY_WIDTH_INFO, 0), &mut info, double, 2.0);
    assert_eq!(info, words(&[-2, -6, 7]));
    assert!(scales_to_logical(QUERY_ABC) && !scales_to_logical(crate::nt_native_gdi::QUERY_OUTLINE));
}
