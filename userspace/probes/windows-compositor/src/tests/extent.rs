use super::{fit, notified, surface_survives};
use crate::{protocol::Frame, Rect};
use syscall::nt_compositor::MAX_DIMENSION;

#[test]
fn a_server_reported_size_replaces_the_one_the_client_asked_for() {
    assert_eq!(notified((128, 128), (96, 64)), Some((96, 64)));
    assert_eq!(notified((128, 128), (128, 64)), Some((128, 64)));
}

#[test]
fn a_notification_that_reports_the_size_already_held_changes_nothing() {
    assert_eq!(notified((128, 128), (128, 128)), None);
}

#[test]
fn a_size_no_window_can_have_is_not_adopted() {
    assert_eq!(notified((128, 128), (0, 64)), None);
    assert_eq!(notified((128, 128), (96, 0)), None);
    assert_eq!(notified((128, 128), (MAX_DIMENSION + 1, 64)), None);
    assert_eq!(notified((128, 128), (96, MAX_DIMENSION + 1)), None);
    assert_eq!(notified((128, 128), (MAX_DIMENSION, MAX_DIMENSION)), Some((MAX_DIMENSION, MAX_DIMENSION)));
}

#[test]
fn a_surface_only_survives_the_extent_it_was_captured_for() {
    assert!(surface_survives((96, 64), (96, 64)));
    assert!(!surface_survives((128, 128), (96, 64)));
    assert!(!surface_survives((96, 64), (96, 65)));
}

#[test]
fn configure_serial_order_survives_request_counter_wrap() {
    use super::obsolete_configure;
    assert!(obsolete_configure(9, 10));
    assert!(!obsolete_configure(10, 10));
    assert!(!obsolete_configure(11, 10));
    assert!(obsolete_configure(u32::MAX, 0));
    assert!(!obsolete_configure(0, u32::MAX));
}

#[test]
fn a_frame_taller_than_the_window_is_clipped_to_the_window() {
    // Captured at 3x3 with full damage; the window is now 3x2.
    let frame = Frame::new(3, 3, 3, (1..=9).collect(), Rect { left: 0, top: 0, right: 3, bottom: 3 }).unwrap();
    let fitted = fit(&frame, 3, 2).unwrap();
    assert_eq!((fitted.width, fitted.height), (3, 2));
    assert_eq!(fitted.damage, Rect { left: 0, top: 0, right: 3, bottom: 2 });
    assert_eq!(fitted.pixels, vec![1, 2, 3, 4, 5, 6]);
}

#[test]
fn a_padded_partial_frame_is_clipped_per_row_and_a_frame_smaller_than_the_window_keeps_its_damage() {
    // 4-wide surface, damage columns 1..4 of rows 1..3, stride 4 (one pad unit).
    let frame = Frame::new(4, 3, 4, vec![10, 11, 12, 0xdead, 20, 21, 22, 0xbeef], Rect { left: 1, top: 1, right: 4, bottom: 3 }).unwrap();
    let narrower = fit(&frame, 3, 3).unwrap();
    assert_eq!(narrower.damage, Rect { left: 1, top: 1, right: 3, bottom: 3 });
    assert_eq!(narrower.pixels, vec![10, 11, 20, 21]);
    let wider = fit(&frame, 6, 5).unwrap();
    assert_eq!((wider.width, wider.height, wider.damage), (6, 5, frame.damage));
    assert_eq!(wider.pixels, vec![10, 11, 12, 20, 21, 22]);
}

#[test]
fn a_frame_whose_damage_lies_outside_the_window_presents_nothing() {
    let frame = Frame::new(4, 4, 1, vec![7], Rect { left: 3, top: 3, right: 4, bottom: 4 }).unwrap();
    assert!(fit(&frame, 3, 3).is_none());
}
