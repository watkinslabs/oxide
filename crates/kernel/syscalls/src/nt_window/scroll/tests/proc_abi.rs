use super::*;
use ipc::win32_window::WindowRect;

#[test]
fn draw_callback_record_preserves_native_offsets_and_zero_tracking() {
    let bytes = draw_record(0x123456789, 0xabcdef123, Rect { left: -3, top: 4, right: 97, bottom: 104 },
        ScrollLayout { arrow_size: 17, thumb_pos: 35, thumb_size: 23 }, 2, true, true, true, (ScrollHit::Nowhere, TrackingInfo::default()));
    assert_eq!(bytes.len(), 104);
    assert_eq!(u64::from_le_bytes(bytes[0..8].try_into().unwrap()), 0x123456789);
    assert_eq!(u64::from_le_bytes(bytes[8..16].try_into().unwrap()), 0xabcdef123);
    let words: alloc::vec::Vec<_> = bytes[16..].chunks_exact(4)
        .map(|chunk| i32::from_le_bytes(chunk.try_into().unwrap())).collect();
    assert_eq!(words, [2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, -3, 4, 97, 104, 2, 17, 35, 23, 1, 0]);
}

#[test]
fn draw_callback_record_carries_hit_test_and_tracking_record() {
    let win = ipc::win32_window::WindowId::from_raw(0x10020).unwrap();
    let info = TrackingInfo { win: Some(win), bar: 2, thumb_pos: 97, thumb_val: 49, vertical: true, hit: ScrollHit::Thumb };
    let bytes = draw_record(1, 2, Rect { left: 0, top: 0, right: 17, bottom: 200 },
        ScrollLayout { arrow_size: 17, thumb_pos: 97, thumb_size: 17 }, 0, true, false, true, (ScrollHit::Thumb, info));
    assert_eq!(u32::from_le_bytes(bytes[20..24].try_into().unwrap()), 3);
    assert_eq!(u64::from_le_bytes(bytes[24..32].try_into().unwrap()), 0x10020);
    let words: alloc::vec::Vec<_> = bytes[32..64].chunks_exact(4).map(|chunk| i32::from_le_bytes(chunk.try_into().unwrap())).collect();
    assert_eq!(words, [2, 97, 49, 1, 3, 0, 0, 1]);
}

#[test]
fn creation_alignment_retains_opposite_edge_and_top_left_takes_precedence() {
    let rect = WindowRect { left: -20, top: 10, right: 80, bottom: 210 };
    assert_eq!(aligned_creation(rect, SBS_VERT, 18, 19), None);
    assert_eq!(aligned_creation(rect, SBS_VERT | SBS_BOTTOM_RIGHT, 18, 19),
        Some(WindowRect { left: 62, ..rect }));
    assert_eq!(aligned_creation(rect, SBS_TOP_LEFT | SBS_BOTTOM_RIGHT, 18, 19),
        Some(WindowRect { bottom: 29, ..rect }));
    for kind in [SBS_SIZEBOX, SBS_SIZEGRIP] {
        assert_eq!(aligned_creation(rect, kind | SBS_TOP_LEFT, 18, 19),
            Some(WindowRect { right: -2, bottom: 29, ..rect }));
        assert_eq!(aligned_creation(rect, kind | SBS_BOTTOM_RIGHT, 18, 19),
            Some(WindowRect { left: 62, top: 191, ..rect }));
    }
}

#[test]
fn setter_decisions_follow_the_control_contract() {
    use ipc::win32_window::{ESB_DISABLE_BOTH, ESB_DISABLE_LTUP, ESB_ENABLE_BOTH, SIF_DISABLENOSCROLL, SIF_PAGE, SIF_POS, SIF_RANGE, SIF_RETURNPREV};
    assert_eq!(get_object((-12i64) as u64), Some(0x1000a));
    assert_eq!(get_object(0xffff_fff4), Some(0x1000a));
    assert_eq!(get_object((-4i64) as u64), None);
    assert_eq!(range_result(5, 5), 0);
    assert_eq!(range_result(-7, 3), (-7i64) as u64);
    let info = set_pos_info(0xffff_ffff);
    assert_eq!((info.cb_size, info.mask, info.pos), (28, SIF_POS | SIF_RETURNPREV, -1));
    assert_eq!(control_enable(SIF_RANGE, true, true, ESB_ENABLE_BOTH), Some(true));
    assert_eq!(control_enable(SIF_PAGE, true, true, ESB_DISABLE_BOTH), Some(false));
    assert_eq!(control_enable(SIF_DISABLENOSCROLL, true, true, ESB_DISABLE_BOTH), None, "no SIF_ALL bit leaves the state alone");
    assert_eq!(control_enable(SIF_POS, true, true, ESB_DISABLE_BOTH), None);
    assert_eq!(control_enable(SIF_RANGE, false, true, ESB_DISABLE_BOTH), None);
    assert_eq!(control_enable(SIF_RANGE, true, false, ESB_DISABLE_BOTH), None);
    assert_eq!(control_enable(SIF_RANGE, true, true, ESB_DISABLE_LTUP), None);
}
