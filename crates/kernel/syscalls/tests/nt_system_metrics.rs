//! Hosted boundary executes production metric routing and canonical immutable settings.
// A narrow #[test] set exercises a slice of the production surface pulled in
// through nonclient.rs/metrics.rs; the rest is real code with no caller here.
#![allow(dead_code, unused_imports)]
use ipc::win32_gdi as owner;
#[path = "../src/nt_wine_window/metrics.rs"]
mod metrics;

fn no_minimized() -> metrics::Minimized { panic!("minimized settings read for an unrelated metric") }

#[test]
fn non_display_metrics_do_not_require_a_desktop_or_native_callback() {
    for (index, value) in [(2,16), (3,16), (5,1), (6,1), (7,3), (8,3), (9,16), (10,16),
        (11,32), (12,32), (13,32), (14,32), (20,16), (21,16), (30,18), (32,4), (33,4),
        (45,2), (46,2), (49,16), (50,16), (52,15), (54,18)] {
        assert_eq!(metrics::route(index | 0x1234_0000_0000, owner::system_metric_default,
            |_| panic!("scalar setting entered native callback"), || panic!("scalar setting queried display"), no_minimized), value);
    }
    let profile = owner::nonclient_defaults(504).unwrap();
    let integer = |offset| i32::from_le_bytes(profile[offset..offset+4].try_into().unwrap());
    assert_eq!(owner::system_metric_default(2), Some(integer(8)));
    assert_eq!(owner::system_metric_default(9), Some(integer(12)));
    assert_eq!(owner::system_metric_default(30), Some(integer(16)));
    assert_eq!(owner::system_metric_default(52), Some(integer(116)));
    assert_eq!(owner::system_metric_default(54), Some(integer(216)));
}

#[test]
fn font_metric_route_preserves_native_continuation_result_without_display_access() {
    for index in [4,15,28,51,53,55,58] {
        let continuation = 0xface_1234_0000_0000 | index;
        assert_eq!(metrics::route(index, owner::system_metric_default, |actual| {
            assert_eq!(actual as u64, index); continuation
        }, || panic!("font metric queried display"), no_minimized), continuation);
        assert_eq!(metrics::route(index, owner::system_metric_default, |_| 0, || None, no_minimized), 0);
    }
    assert_eq!(metrics::route(31, owner::system_metric_default,
        |_| panic!("canonical caption height entered native callback"),
        || panic!("caption height queried display"), no_minimized),
        owner::system_metric_default(31).unwrap() as u64);
    for index in [0,1,76,77,78,79,80,u64::MAX] {
        assert_eq!(metrics::route(index, owner::system_metric_default,
            |_| panic!("display or unknown index entered font callback"), || None, no_minimized), 0);
    }
}

/// Native answers for the font metrics, one desktop, and the minimized settings.
fn derived(index: u64) -> i32 {
    use syscall::nt_compositor::{Monitor, Rect};
    let monitors = vec![Monitor { monitor: Rect { x: 0, y: 0, width: 1024, height: 768 },
        workarea: Rect { x: 0, y: 0, width: 1024, height: 740 } }];
    let native = |index: u32| match index { 4 => 19, 28 => 112, 58 => 24, other => panic!("unexpected native metric {other}") };
    let minimized = || metrics::Minimized { width: 154, horz_gap: 0, vert_gap: 2, arrange: 8 };
    metrics::route(index, owner::system_metric_default, native, || Some(monitors.clone()), minimized) as i32
}

#[test]
fn track_and_window_state_metrics_compose_from_the_profile_the_font_answers_and_the_desktop() {
    // SM_CXFRAME/SM_CYFRAME from the scalar profile.
    let frame = owner::system_metric_default(32).unwrap();
    assert_eq!(frame, owner::system_metric_default(33).unwrap());
    // SM_CXMIN is the native caption-font answer; SM_CYMIN = SM_CYCAPTION + 2 frames.
    assert_eq!(derived(28), 112);
    assert_eq!(derived(29), 19 + 2 * frame);
    // The minimum tracking size is the minimum window size.
    assert_eq!(derived(34), 112);
    assert_eq!(derived(35), 19 + 2 * frame);
    // Maximum tracking: the virtual screen plus 4 and two frames.
    assert_eq!(derived(59), 1024 + 4 + 2 * frame);
    assert_eq!(derived(60), 768 + 4 + 2 * frame);
    // Maximized: the primary screen plus two frames across, two captions down.
    assert_eq!(derived(61), 1024 + 2 * frame);
    assert_eq!(derived(62), 768 + 2 * 19);
    // Minimized: icon width + 6 across, the native caption height + 6 down.
    assert_eq!(derived(57), 160);
    assert_eq!(derived(58), 24);
    // Spacing adds the gaps; the arrangement is the setting.
    assert_eq!(derived(47), 160);
    assert_eq!(derived(48), 26);
    assert_eq!(derived(56), 8);
}
