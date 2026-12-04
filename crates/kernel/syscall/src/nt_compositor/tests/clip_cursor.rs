use super::*;

#[test]
fn a_clip_is_a_kernel_record_carrying_a_rectangle_or_a_release() {
    assert_eq!(Opcode::decode(14), Ok(Opcode::ClipCursor));
    assert!(!Opcode::ClipCursor.from_backend());
    let confine = ClipCursor { rect: Some((10, 20, 11, 21)) };
    let record = Record::new(Opcode::ClipCursor, 1, 7, confine.encode()).unwrap();
    assert_eq!(ClipCursor::decode(&record.payload), Ok(confine));
    let release = ClipCursor { rect: None };
    assert_eq!(ClipCursor::decode(&Record::new(Opcode::ClipCursor, 2, 7, release.encode()).unwrap().payload), Ok(release));
}

#[test]
fn an_inverted_clip_or_an_unknown_mode_is_refused() {
    let inverted = ClipCursor { rect: Some((10, 20, 9, 21)) }.encode();
    assert_eq!(Record::new(Opcode::ClipCursor, 1, 7, inverted), Err(Error::Payload));
    let mut mode = ClipCursor { rect: None }.encode(); mode[0] = 2;
    assert_eq!(Record::new(Opcode::ClipCursor, 1, 7, mode), Err(Error::Payload));
    assert_eq!(Record::new(Opcode::ClipCursor, 1, 7, alloc::vec![0; 16]), Err(Error::Length));
}

#[test]
fn motion_is_a_display_record_of_four_words() {
    assert_eq!(Opcode::decode(0x10b), Ok(Opcode::Motion));
    assert!(Opcode::Motion.from_backend());
    assert!(Record::new(Opcode::Motion, 1, 7, alloc::vec![0; 16]).is_ok());
    assert_eq!(Record::new(Opcode::Motion, 1, 7, alloc::vec![0; 20]), Err(Error::Length));
}
