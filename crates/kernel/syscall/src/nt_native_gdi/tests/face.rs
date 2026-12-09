use super::*;
use crate::nt_native_gdi::{MeasureRequest, QueryRequest, TextRequest};

#[test]
fn logfont_selection_fields_round_trip_at_their_record_offsets() {
    let mut record = [0u8; LOGFONTW_RECORD_BYTES];
    let face = LogicalFace { underline: 1, strike_out: 1, charset: 2, out_precision: 7, quality: 3, pitch_and_family: 0x31,
        ..LogicalFace::named("Marlett", 0, 0) };
    face.write_logfont(&mut record).unwrap();
    assert_eq!(&record[21..28], &[1, 1, 2, 7, 0, 3, 0x31]);
    assert_eq!(u16::from_le_bytes([record[28], record[29]]), u16::from(b'M'));
    assert_eq!(LogicalFace::from_logfont(&record), Some(face));
    assert_eq!(face.face_name(), "Marlett".encode_utf16().collect::<alloc::vec::Vec<_>>().as_slice());
    assert_eq!(LogicalFace::from_logfont(&record[..LOGFONTW_RECORD_BYTES - 1]), None);
}

#[test]
fn a_full_face_name_is_written_terminated_and_read_without_terminator() {
    let mut face = LogicalFace::NONE;
    face.name = [u16::from(b'a'); FACE_NAME_UNITS];
    assert_eq!(face.face_name().len(), FACE_NAME_UNITS);
    let mut record = [0xffu8; LOGFONTW_RECORD_BYTES];
    face.write_logfont(&mut record).unwrap();
    let read = LogicalFace::from_logfont(&record).unwrap();
    assert_eq!(read.face_name().len(), FACE_NAME_UNITS - 1, "LF_FACESIZE - 1 units survive");
    assert_eq!(LogicalFace::named(&"b".repeat(40), 0, 0).face_name().len(), FACE_NAME_UNITS - 1);
}

#[test]
fn every_callback_record_keeps_a_distinct_size_after_the_face_is_appended() {
    let sizes = [core::mem::size_of::<TextRequest>(), core::mem::size_of::<MeasureRequest>(), core::mem::size_of::<QueryRequest>()];
    assert!(sizes[0] != sizes[1] && sizes[1] != sizes[2] && sizes[0] != sizes[2], "{sizes:?}");
    assert_eq!(core::mem::size_of::<LogicalFace>(), FACE_NAME_UNITS * 2 + 8);
    // No implicit padding: each record is the sum of its fields, so a byte copy covers only initialized bytes.
    assert_eq!(sizes, [192, 168, 176]);
}
