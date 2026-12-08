//! One realization per face: what the backend answered for a face is what
//! every later reader of that face gets, and an unrealized face has nothing.
use super::*;

/// Faces no other test realizes. The table is session-wide and bounded, so
/// every test that writes or reads it holds the face lock.
fn face(height: i32) -> Font { Font { height: -1000 - height, width: 0, weight: 400, italic: false } }

#[test]
fn an_unrealized_face_has_no_metrics() {
    let _face = crate::win32_gdi::face_test_lock().lock();
    assert_eq!(realized_face(face(1)), None, "nothing answers for a face the backend never realized");
}

#[test]
fn a_realized_face_answers_its_own_cells_and_no_other_face_s() {
    let _face = crate::win32_gdi::face_test_lock().lock();
    let cells = FaceCells::uniform(6, 15, 12);
    publish_realized_face(face(2), cells);
    assert_eq!(realized_face(face(2)), Some(cells));
    assert_eq!(realized_face(Font { italic: true, ..face(2) }), None, "an italic face is a different realization");
}

#[test]
fn a_face_realized_again_replaces_its_earlier_answer_in_place() {
    let _face = crate::win32_gdi::face_test_lock().lock();
    publish_realized_face(face(3), FaceCells::uniform(5, 11, 9));
    publish_realized_face(face(3), FaceCells::uniform(7, 17, 13));
    assert_eq!(realized_face(face(3)).map(|cells| cells.height()), Some(17));
}

/// The table is bounded: a face pushed out is absent, and so is realized
/// again by its next reader rather than answered with a stale or guessed number.
#[test]
fn the_oldest_face_leaves_when_the_table_is_full() {
    let _face = crate::win32_gdi::face_test_lock().lock();
    publish_realized_face(face(100), FaceCells::uniform(5, 11, 9));
    for index in 0..REALIZED_FACES as i32 { publish_realized_face(face(200 + index), FaceCells::uniform(5, 11, 9)); }
    assert_eq!(realized_face(face(100)), None);
    assert!(realized_face(face(200 + REALIZED_FACES as i32 - 1)).is_some());
}
