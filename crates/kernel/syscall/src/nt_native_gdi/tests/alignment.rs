//! Reference-point placement of one run and the current position it leaves.
use super::*;

#[test]
fn the_horizontal_field_names_left_centre_or_right_edge() {
    assert_eq!(aligned_origin(100, 50, 0, 40, 12, 3), Some((100, 50)));
    assert_eq!(aligned_origin(100, 50, TA_CENTER, 41, 12, 3), Some((80, 50)));
    assert_eq!(aligned_origin(100, 50, TA_RIGHT, 40, 12, 3), Some((60, 50)));
    assert_eq!(aligned_origin(100, 50, 4, 40, 12, 3), Some((100, 50)), "the fourth horizontal value names no edge");
}

#[test]
fn the_vertical_field_names_top_baseline_or_bottom() {
    assert_eq!(aligned_origin(0, 50, 0, 0, 12, 3), Some((0, 50)));
    assert_eq!(aligned_origin(0, 50, TA_BASELINE, 0, 12, 3), Some((0, 38)));
    assert_eq!(aligned_origin(0, 50, TA_BOTTOM, 0, 12, 3), Some((0, 35)));
    assert_eq!(aligned_origin(0, 50, 0x10, 0, 12, 3), Some((0, 38)), "a lone high bit leaves the point on the baseline");
    assert_eq!(aligned_origin(i32::MIN, 0, TA_RIGHT, 1, 0, 0), None);
}

#[test]
fn a_current_position_run_moves_the_position_past_its_reference_edge() {
    assert_eq!(updated_position(TA_UPDATECP, 3, (10, 20), 30), Some((40, 20)));
    assert_eq!(updated_position(TA_UPDATECP | TA_BASELINE, 3, (10, 20), 30), Some((40, 20)));
    assert_eq!(updated_position(TA_UPDATECP | TA_RIGHT, 3, (10, 20), 30), Some((-20, 20)));
    assert_eq!(updated_position(TA_UPDATECP | TA_CENTER, 3, (10, 20), 30), None);
    assert_eq!(updated_position(TA_UPDATECP, 0, (10, 20), 30), None, "a run of no text leaves the position");
    assert_eq!(updated_position(0, 3, (10, 20), 30), None);
}

#[test]
fn a_drawn_answer_carries_its_width() {
    let answer = text_answer(-7);
    assert!(answer_drawn(answer));
    assert_eq!(answer_width(answer), -7);
    assert!(!answer_drawn(0));
}
