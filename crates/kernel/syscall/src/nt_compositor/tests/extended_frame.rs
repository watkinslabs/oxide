use super::*;
use super::extended_frame::ExtendedFrame;

#[test]
fn extended_frame_round_trips_each_kind_as_a_kernel_record() {
    assert_eq!(Opcode::decode(12), Ok(Opcode::ExtendedFrame));
    assert!(!Opcode::ExtendedFrame.from_backend());
    for value in [ExtendedFrame::None, ExtendedFrame::Whole, ExtendedFrame::Band { left: 1, top: 34, right: 2, bottom: 0 }] {
        let record = Record::new(Opcode::ExtendedFrame, 1, 7, value.encode()).unwrap();
        assert_eq!(Header::decode(&record.encode().unwrap()[..HEADER_LEN]), Ok(record.header));
        assert_eq!(ExtendedFrame::decode(&record.payload), Ok(value));
    }
}

#[test]
fn extended_frame_refuses_unknown_kinds_stray_insets_and_bad_lengths() {
    let mut whole = ExtendedFrame::Whole.encode();
    whole[4] = 1;
    assert_eq!(Record::new(Opcode::ExtendedFrame, 1, 7, whole), Err(Error::Payload));
    let mut kind = ExtendedFrame::None.encode();
    kind[0] = 3;
    assert_eq!(Record::new(Opcode::ExtendedFrame, 1, 7, kind), Err(Error::Payload));
    let huge = ExtendedFrame::Band { left: MAX_DIMENSION + 1, top: 0, right: 0, bottom: 0 }.encode();
    assert_eq!(Record::new(Opcode::ExtendedFrame, 1, 7, huge), Err(Error::Payload));
    for len in [0, 16, 24] { assert_eq!(Record::new(Opcode::ExtendedFrame, 1, 7, alloc::vec![0; len]), Err(Error::Length)); }
}

#[test]
fn extended_frame_band_covers_only_its_inset_edges() {
    let band = ExtendedFrame::Band { left: 2, top: 3, right: 1, bottom: 0 };
    assert!(band.covers(5, 2, 10, 10));
    assert!(!band.covers(5, 3, 10, 10));
    assert!(band.covers(1, 9, 10, 10));
    assert!(band.covers(9, 5, 10, 10));
    assert!(!band.covers(8, 9, 10, 10));
    assert!(!band.covers(10, 0, 10, 10));
    assert!(ExtendedFrame::Whole.covers(9, 9, 10, 10));
    assert!(!ExtendedFrame::None.covers(0, 0, 10, 10));
}
