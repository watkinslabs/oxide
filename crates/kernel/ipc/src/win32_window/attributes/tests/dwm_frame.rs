//! Extended-frame margins stored beside the window record, and the band they extend.
use super::*;
use syscall::nt_compositor::extended_frame::ExtendedFrame;

const WINDOW: WindowRect = WindowRect { left: 100, top: 50, right: 450, bottom: 350 };

fn margins(left: i32, right: i32, top: i32, bottom: i32) -> DwmMargins { DwmMargins { left, right, top, bottom } }

#[test]
fn a_band_is_the_nonclient_inset_plus_the_margin_on_each_side() {
    let client = WindowRect { left: 108, top: 50, right: 442, bottom: 342 };
    assert_eq!(extended_frame(WINDOW, client, margins(0, 0, 34, 0)),
        ExtendedFrame::Band { left: 8, top: 34, right: 8, bottom: 8 });
    assert_eq!(extended_frame(WINDOW, WINDOW, margins(1, 2, 3, 4)), ExtendedFrame::Band { left: 1, top: 3, right: 2, bottom: 4 });
}

#[test]
fn zero_margins_extend_nothing_and_a_negative_one_extends_the_whole_client() {
    assert_eq!(extended_frame(WINDOW, WINDOW, margins(0, 0, 0, 0)), ExtendedFrame::None);
    assert_eq!(extended_frame(WINDOW, WINDOW, margins(-1, -1, -1, -1)), ExtendedFrame::Whole);
    assert_eq!(extended_frame(WINDOW, WINDOW, margins(0, 0, 0, -1)), ExtendedFrame::Whole);
}

#[test]
fn margins_live_on_the_window_record_and_die_with_it() {
    let mut windows = WindowManager::new();
    let id = windows.create(1, None, 0).unwrap();
    windows.set_rect(id, WindowRect { left: 0, top: 0, right: 200, bottom: 100 }).unwrap();
    assert_eq!(windows.window_extended_frame(id), None);
    windows.set_dwm_margins(id, margins(0, 0, 30, 0)).unwrap();
    assert_eq!(windows.dwm_margins(id), Some(margins(0, 0, 30, 0)));
    assert_eq!(windows.window_extended_frame(id), Some(ExtendedFrame::Band { left: 0, top: 30, right: 0, bottom: 0 }));
    windows.set_dwm_margins(id, margins(0, 0, 0, 0)).unwrap();
    assert_eq!(windows.window_extended_frame(id), Some(ExtendedFrame::None));
    windows.destroy(id).unwrap();
    assert_eq!(windows.set_dwm_margins(id, margins(0, 0, 1, 0)), Err(WindowError::NoSuchWindow));
    assert!(windows.attributes.iter().all(|(window, _)| *window != id));
}
