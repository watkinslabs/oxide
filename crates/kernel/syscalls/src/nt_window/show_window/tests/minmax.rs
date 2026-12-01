use super::minmax::*;
use ipc::win32_window::{WindowRect, NO_POINT};

const CAPTION_FRAME: u32 = 0x00cf_0000; // WS_OVERLAPPEDWINDOW
const BORDERLESS_POPUP: u32 = 0x8000_0000;

fn rect(l: i32, t: i32, r: i32, b: i32) -> WindowRect { WindowRect { left: l, top: t, right: r, bottom: b } }

fn inputs(style: u32) -> MinMaxInputs {
    // A 1024x768 desktop grown by a 4-pixel sizing frame and a 19-pixel caption.
    MinMaxInputs { style, window: rect(30, 40, 330, 240), frame: rect(-4, -23, 1028, 772),
        min_track: (112, 27), max_track: (1036, 780), max_pos: NO_POINT }
}

#[test]
fn default_is_the_parent_client_grown_by_the_frame_at_minus_the_insets() {
    let (info, inc) = default_min_max(&inputs(CAPTION_FRAME));
    assert_eq!(inc, (4, 23));
    assert_eq!(info, MinMaxInfo { reserved: (30, 40), max_size: (1032, 795), max_position: (-4, -23),
        min_track: (112, 27), max_track: (1036, 780) });
    let (info, _) = default_min_max(&inputs(BORDERLESS_POPUP));
    assert_eq!(info.min_track, (8, 46), "a frameless window's minimum is twice its insets");
    let (info, _) = default_min_max(&MinMaxInputs { max_pos: (7, 9), ..inputs(CAPTION_FRAME) });
    assert_eq!(info.max_position, (7, 9), "a recorded maximized point wins");
}

#[test]
fn a_caption_frames_with_the_dialog_frame_alone() {
    assert_eq!(adjusted_style(CAPTION_FRAME), CAPTION_FRAME & !0x0080_0000);
    assert_eq!(adjusted_style(0x0080_0000), 0x0080_0000);
}

#[test]
fn an_unchanged_primary_default_moves_to_the_windows_monitor_and_tracking_never_inverts() {
    let (info, inc) = default_min_max(&inputs(CAPTION_FRAME));
    let primary = rect(0, 0, 1024, 768);
    let work = rect(0, 0, 1024, 740);
    let adapted = adapt_min_max(MinMaxInfo { max_size: (1032, 814), ..info }, inc, work, primary);
    assert_eq!((adapted.max_size, adapted.max_position), ((1032, 786), (-4, -23)));
    let mine = adapt_min_max(MinMaxInfo { max_size: (500, 400), max_position: (10, 10), min_track: (600, 900), ..info }, inc, work, primary);
    assert_eq!((mine.max_size, mine.max_position), ((500, 400), (10, 10)), "the application's own answer is kept");
    assert_eq!(mine.max_track, (1036, 900));
    assert_eq!(maximized_rect(CAPTION_FRAME, primary, work), work);
    assert_eq!(maximized_rect(BORDERLESS_POPUP, primary, work), primary);
    assert_eq!(maximized_rect(CAPTION_FRAME | 0x4000_0000, primary, work), primary, "a child maximizes over the whole parent");
    assert_eq!(maximized_window(&adapted), rect(-4, -23, 1028, 763));
}

#[test]
fn tracking_clamps_above_always_and_below_unless_minimized() {
    let info = MinMaxInfo { min_track: (100, 50), max_track: (800, 600), ..MinMaxInfo::default() };
    assert_eq!(clamp_track((10, 1000), &info, false), (100, 600));
    assert_eq!(clamp_track((10, 1000), &info, true), (10, 600));
    assert_eq!(clamp_track((300, 200), &info, false), (300, 200));
}

#[test]
fn minmaxinfo_is_five_points_in_field_order() {
    let info = MinMaxInfo { reserved: (1, 2), max_size: (3, 4), max_position: (5, 6), min_track: (7, 8), max_track: (-9, 10) };
    let bytes = info.encode();
    assert_eq!(bytes.len(), 40);
    assert_eq!(i32::from_le_bytes(bytes[24..28].try_into().unwrap()), 7);
    assert_eq!(i32::from_le_bytes(bytes[32..36].try_into().unwrap()), -9);
    assert_eq!(MinMaxInfo::decode(&bytes), info);
}

#[test]
fn a_minimized_window_keeps_a_fitting_point_else_takes_the_first_free_slot() {
    let parent = rect(0, 0, 1024, 740);
    let m = Arrangement { horz_gap: 0, vert_gap: 0, arrange: 0 };
    assert_eq!(minimized_pos((100, 100), parent, (160, 24), m, &[]), (100, 100));
    assert_eq!(minimized_pos(NO_POINT, parent, (160, 24), m, &[]), (0, 716), "bottom left");
    let taken = [rect(0, 716, 160, 740)];
    assert_eq!(minimized_pos(NO_POINT, parent, (160, 24), m, &taken), (160, 716), "rightwards");
    let up = Arrangement { horz_gap: 2, vert_gap: 3, arrange: 0x4 };
    assert_eq!(minimized_pos(NO_POINT, parent, (160, 24), up, &[rect(2, 713, 162, 737)]), (2, 686), "upwards");
    let top_right = Arrangement { horz_gap: 0, vert_gap: 0, arrange: 0x3 };
    assert_eq!(minimized_pos(NO_POINT, parent, (160, 24), top_right, &[]), (864, 0));
}

#[test]
fn a_window_is_on_the_monitor_it_overlaps_most_else_the_primary() {
    let a = Screen { monitor: rect(0, 0, 1024, 768), work: rect(0, 0, 1024, 740) };
    let b = Screen { monitor: rect(1024, 0, 2048, 768), work: rect(1024, 0, 2048, 768) };
    assert_eq!(screen_for(rect(900, 0, 1400, 100), &[a, b]), Some(b));
    assert_eq!(screen_for(rect(-32000, -32000, -31840, -31976), &[a, b]), Some(a));
    assert_eq!(screen_for(rect(0, 0, 1, 1), &[]), None);
}
