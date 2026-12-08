//! Advances, the extent they sum to, and the metrics a realized face reports.
use super::*;

/// One sub-pixel advance per character of the printable block.
fn table(advance: impl Fn(u16) -> u16) -> FaceCells {
    let mut words = [0u8; CELL_TABLE_BYTES];
    for index in 0..CELL_COUNT {
        let unit = CELL_FIRST + index as u16;
        words[index * 2..index * 2 + 2].copy_from_slice(&advance(unit).to_le_bytes());
    }
    FaceCells::from_words(&words, 16, 13).unwrap()
}

#[test]
fn a_fixed_pitch_face_answers_one_advance_for_every_character() {
    let cells = FaceCells::uniform(5, 11, 9);
    assert_eq!(cells.extent(&[b'i' as u16, b'W' as u16]), 10);
    assert_eq!(cells.char_size(), (5, 11));
}

#[test]
fn a_run_is_measured_by_its_own_glyphs_not_by_a_character_count() {
    // A narrow character and a wide one, so a count times an average cannot
    // reproduce either run.
    let cells = table(|unit| if unit == b'i' as u16 { 3 * CELL_SCALE as u16 } else { 9 * CELL_SCALE as u16 });
    assert_eq!(cells.extent(&[b'i' as u16; 4]), 12);
    assert_eq!(cells.extent(&[b'W' as u16; 4]), 36);
    assert_ne!(cells.extent(&[b'i' as u16; 4]), cells.extent(&[b'W' as u16; 4]));
}

#[test]
fn sub_pixel_advances_sum_before_they_round_once() {
    // Half a pixel each: eight of them are four pixels, not eight.
    let cells = table(|_| CELL_SCALE as u16 / 2);
    assert_eq!(cells.extent(&[b'a' as u16; 8]), 4);
    assert_eq!(cells.extent(&[b'a' as u16; 1]), 1);
}

#[test]
fn the_character_size_is_the_fifty_two_letter_sample_the_reference_quotes() {
    // Every letter six pixels: the sample is 312 wide, and the quoted size is
    // (312 / 26 + 1) / 2 = 6.
    let cells = table(|_| 6 * CELL_SCALE as u16);
    assert_eq!(cells.char_size(), (6, 16));
    // Ten pixels each gives (520 / 26 + 1) / 2 = 10.
    let cells = table(|_| 10 * CELL_SCALE as u16);
    assert_eq!(cells.char_size().0, 10);
}

#[test]
fn a_character_outside_the_measured_block_takes_the_block_mean() {
    let cells = table(|_| 4 * CELL_SCALE as u16);
    assert_eq!(cells.advance(0x4e00), 4 * CELL_SCALE as u16);
    assert_eq!(cells.extent(&[0x4e00, 0x4e01]), 8);
}

#[test]
fn a_table_of_the_wrong_length_is_refused() {
    assert_eq!(FaceCells::from_words(&[0u8; CELL_TABLE_BYTES - 2], 16, 13), None);
    assert_eq!(FaceCells::from_words(&[0u8; CELL_TABLE_BYTES + 2], 16, 13), None);
}

/// One answer as the backend writes it: the `TEXTMETRICW` prefix, then a
/// seven-pixel advance for every character.
fn answer(height: i32, ascent: i32, descent: i32, average: i32, widest: i32) -> [u8; CELL_ANSWER_BYTES] {
    let mut answer = [0u8; CELL_ANSWER_BYTES];
    for (at, value) in [(0, height), (4, ascent), (8, descent), (20, average), (24, widest)] {
        answer[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }
    let table = CELL_ANSWER_BYTES - CELL_TABLE_BYTES;
    for slot in answer[table..].chunks_exact_mut(2) { slot.copy_from_slice(&(7 * CELL_SCALE as u16).to_le_bytes()); }
    answer
}

/// The answer carries the face's own metrics ahead of its advances, and the
/// text metrics a device context reports are exactly those: nothing derives
/// a descent or a width from the logical height.
#[test]
fn an_answer_carries_the_face_s_own_text_metrics() {
    let cells = cells_from_answer(&answer(15, 12, 3, 7, 11)).unwrap();
    assert_eq!((cells.height(), cells.ascent()), (15, 12));
    assert_eq!(cells.metrics(), FaceMetrics { height: 15, ascent: 12, descent: 3, average_width: 7, max_width: 11 });
    let metrics = cells.text_metrics();
    assert_eq!((metrics.height, metrics.ascent, metrics.descent, metrics.average_width, metrics.max_width), (15, 12, 3, 7, 11));
    assert_eq!(metrics.character_width, cells.char_size().0, "the character size is the sample's, not the average field");
}

/// A record no face could report is refused rather than kept: an ascent
/// outside the cell, a descent that does not complete it, or widths that are
/// not a face's.
#[test]
fn an_answer_no_face_could_give_is_refused() {
    for bad in [0i32, -1, 16] {
        assert_eq!(cells_from_answer(&answer(15, bad, 15 - bad, 7, 11)), None, "ascent {bad} lies outside a 15-row cell");
    }
    assert_eq!(cells_from_answer(&answer(15, 12, 4, 7, 11)), None, "ascent and descent make the height");
    assert_eq!(cells_from_answer(&answer(15, 12, 3, 0, 11)), None, "a face has an average advance");
    assert_eq!(cells_from_answer(&answer(15, 12, 3, 7, 6)), None, "the widest advance is not narrower than the mean");
    assert_eq!(cells_from_answer(&answer(15, 12, 3, 7, 11)[..CELL_ANSWER_BYTES - 2]), None);
}

#[test]
fn a_letter_sample_under_one_pixel_per_pair_quotes_zero_width() {
    // (52 * 0 / 26 + 1) / 2 = 0: the sample's quotient stands, unclamped.
    assert_eq!(FaceCells::uniform(0, 10, 8).char_size(), (0, 10));
}
