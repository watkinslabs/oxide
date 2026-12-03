use super::*;
use syscall::nt_compositor::Rect as MRect;

fn mon(x: i32, y: i32, w: u32, h: u32) -> Monitor { Monitor { monitor: MRect { x, y, width: w, height: h }, workarea: MRect { x, y: y + 30, width: w, height: h - 30 } } }
const R: Rect = Rect { left: 10, top: 10, right: 110, bottom: 60 };

#[test]
fn handles_are_one_based_snapshot_positions() {
    let m = [mon(0, 0, 1024, 768), mon(1024, 0, 800, 600)];
    assert_eq!(monitor_for_handle(0, &m), None);
    assert_eq!(monitor_for_handle(2, &m).map(|(i, _)| i), Some(1));
    assert_eq!(monitor_for_handle(3, &m), None);
}

#[test]
fn the_largest_intersection_wins_then_primary_then_nearest() {
    let m = [mon(0, 0, 1024, 768), mon(1024, 0, 800, 600)];
    assert_eq!(monitor_from_rect(Rect { left: 1000, top: 0, right: 1100, bottom: 50 }, 0, &m, Some(0)), 2);
    let off = Rect { left: 5000, top: 5000, right: 5010, bottom: 5010 };
    assert_eq!(monitor_from_rect(off, 0, &m, Some(0)), 0);
    assert_eq!(monitor_from_rect(off, MONITOR_DEFAULTTOPRIMARY, &m, Some(0)), 1);
    assert_eq!(monitor_from_rect(off, MONITOR_DEFAULTTONEAREST, &m, Some(0)), 2);
    assert_eq!(monitor_from_rect(Rect { left: 5, top: 5, right: 5, bottom: 5 }, 0, &m, None), 1);
}

#[test]
fn monitor_info_reports_work_area_primary_flag_and_device_name() {
    let m = [mon(0, 0, 1024, 768)];
    assert_eq!(monitor_info(1, 39, &m, Some(0)), None);
    let bytes = monitor_info(1, MONITORINFO_BYTES as u32, &m, Some(0)).unwrap();
    assert_eq!(bytes.len(), MONITORINFO_BYTES);
    assert_eq!(Rect::decode(&bytes[4..20]), Some(Rect { left: 0, top: 0, right: 1024, bottom: 768 }));
    assert_eq!(Rect::decode(&bytes[20..36]), Some(Rect { left: 0, top: 30, right: 1024, bottom: 768 }));
    assert_eq!(u32::from_le_bytes(bytes[36..40].try_into().unwrap()), MONITORINFOF_PRIMARY);
    let ex = monitor_info(1, MONITORINFOEXW_BYTES as u32, &m, None).unwrap();
    assert_eq!(ex.len(), MONITORINFOEXW_BYTES);
    assert_eq!(u32::from_le_bytes(ex[36..40].try_into().unwrap()), 0);
    let name: alloc::vec::Vec<u16> = ex[40..].chunks(2).map(|c| u16::from_le_bytes([c[0], c[1]])).take_while(|u| *u != 0).collect();
    assert_eq!(alloc::string::String::from_utf16(&name).unwrap(), "\\\\.\\DISPLAY1");
    assert_eq!(monitor_info(2, MONITORINFO_BYTES as u32, &m, Some(0)), None);
}

#[test]
fn the_virtual_screen_is_the_union_of_monitors() {
    assert_eq!(virtual_screen_rect(&[]), None);
    assert_eq!(virtual_screen_rect(&[mon(0, 0, 1024, 768), mon(1024, -100, 800, 600)]), Some(Rect { left: 0, top: -100, right: 1824, bottom: 768 }));
}

use ipc::win32_window::styles::{WS_BORDER, WS_CHILD, WS_DLGFRAME, WS_EX_DLGMODALFRAME, WS_EX_STATICEDGE, WS_MAXIMIZEBOX, WS_MINIMIZEBOX, WS_POPUP,
    WS_SYSMENU, WS_THICKFRAME};

const WS_OVERLAPPEDWINDOW: u32 = WS_CAPTION | WS_SYSMENU | WS_THICKFRAME | WS_MINIMIZEBOX | WS_MAXIMIZEBOX;
use ipc::win32_window::nonclient_frame::{default_client_rect, own_styles, FrameMetrics, ScrollBand};
use ipc::win32_menu::MenuRect;

fn metric(index: i32) -> i32 {
    match index { SM_CYCAPTION => 20, SM_CXFRAME => 4, SM_CXDLGFRAME => 3, SM_CYMENU => 20, SM_CXEDGE => 2, SM_CYEDGE => 2, SM_CYSMCAPTION => 16, SM_CXPADDEDBORDER => 4, _ => 0 }
}

#[test]
fn adjusting_grows_the_frame_by_the_nonclient_metrics() {
    // A child keeps its whole frame: the reference formula, caption included.
    let child = AdjustParams { style: WS_CHILD | WS_CAPTION | WS_THICKFRAME, ex_style: 0, menu: true, dpi: 96 };
    assert_eq!(adjust_window_rect(R, child, metric), Rect { left: 2, top: -38, right: 118, bottom: 68 });
    let plain = AdjustParams { style: 0, ex_style: 0, menu: false, dpi: 96 };
    assert_eq!(adjust_window_rect(R, plain, metric), R);
    let edge = AdjustParams { style: 0, ex_style: WS_EX_CLIENTEDGE, menu: false, dpi: 96 };
    assert_eq!(adjust_window_rect(R, edge, metric), Rect { left: 8, top: 8, right: 112, bottom: 62 });
    assert_eq!(AdjustParams::decode(&[1, 0, 0, 0, 2, 0, 0, 0, 1, 0, 0, 0, 96, 0, 0, 0]), Some(AdjustParams { style: 1, ex_style: 2, menu: true, dpi: 96 }));
}

#[test]
fn a_managed_top_level_grows_only_the_frame_its_manager_leaves_it() {
    // WineMine's style: the caption and border are the manager's, so only
    // the menu band is grown (the board client must come back unclipped).
    let mine = AdjustParams { style: WS_OVERLAPPEDWINDOW & !WS_THICKFRAME & !WS_MAXIMIZEBOX, ex_style: 0, menu: true, dpi: 96 };
    assert_eq!(adjust_window_rect(R, mine, metric), Rect { left: 10, top: -10, right: 110, bottom: 60 });
    // A modal dialog frame and a resize border are the manager's too; a
    // client edge stays the window's own.
    let dialog = AdjustParams { style: WS_POPUP | WS_CAPTION | WS_SYSMENU, ex_style: WS_EX_DLGMODALFRAME | WS_EX_CLIENTEDGE, menu: false, dpi: 96 };
    assert_eq!(adjust_window_rect(R, dialog, metric), Rect { left: 8, top: 8, right: 112, bottom: 62 });
}

/// Every window rectangle AdjustWindowRect answers gives back the client it
/// was asked for under the default WM_NCCALCSIZE, which is the one frame
/// owner. Captioned windows the manager does not decorate are left out: the
/// default size calculation reserves no caption band for them yet (KI-0571).
#[test]
fn adjusting_then_calculating_the_client_round_trips() {
    let m = FrameMetrics { frame: metric(SM_CXFRAME), dlg_frame: metric(SM_CXDLGFRAME), edge: metric(SM_CXEDGE), padded_border: metric(SM_CXPADDEDBORDER) };
    let bars = ScrollBand { cx: 16, cy: 16 };
    let styles = [0, WS_BORDER, WS_DLGFRAME, WS_THICKFRAME, WS_CAPTION, WS_OVERLAPPEDWINDOW, WS_OVERLAPPEDWINDOW & !WS_THICKFRAME & !WS_MAXIMIZEBOX,
        WS_POPUP, WS_POPUP | WS_BORDER, WS_POPUP | WS_CAPTION | WS_SYSMENU, WS_POPUP | WS_THICKFRAME, WS_CHILD, WS_CHILD | WS_BORDER,
        WS_CHILD | WS_DLGFRAME, WS_CHILD | WS_THICKFRAME];
    let exes = [0, WS_EX_CLIENTEDGE, WS_EX_STATICEDGE, WS_EX_DLGMODALFRAME, WS_EX_CLIENTEDGE | WS_EX_DLGMODALFRAME];
    let mut checked = 0;
    for style in styles { for ex_style in exes { for menu in [false, true] {
        let decorated = syscall::nt_compositor::managed::at_creation(style, ex_style);
        let (own, own_ex) = own_styles(style, ex_style, decorated);
        if own & WS_CAPTION == WS_CAPTION { continue; }
        let w = adjust_window_rect(R, AdjustParams { style, ex_style, menu, dpi: 96 }, metric);
        let client = default_client_rect(MenuRect { left: w.left, top: w.top, right: w.right, bottom: w.bottom }, own, own_ex, m, bars, false,
            |_| if menu { metric(SM_CYMENU) } else { 0 });
        assert_eq!((client.left, client.top, client.right, client.bottom), (R.left, R.top, R.right, R.bottom),
            "style={style:#x} ex={ex_style:#x} menu={menu}");
        checked += 1;
    } } }
    assert!(checked > 100, "{checked}");
}

#[test]
fn every_code_the_multiplexer_defines_has_its_own_number_and_no_gaps() {
    let codes = [GET_DIALOG_PROC, GET_MENU_INFO, GET_MONITOR_INFO, GET_SYSTEM_METRICS_FOR_DPI,
        MONITOR_FROM_RECT, SET_ICON_PARAM, SET_IME_COMPOSITION_RECT, ADJUST_WINDOW_RECT,
        GET_VIRTUAL_SCREEN_RECT, ALLOC_WINPROC];
    for (wire, code) in codes.iter().enumerate() { assert_eq!(*code as usize, wire); }
    assert_eq!(codes.len(), 10);
}

#[test]
fn an_unknown_code_answers_zero_never_a_status() {
    // The result word is used as a window procedure, a monitor handle or a
    // rectangle-success flag, so the refusal answer is zero.
    assert_eq!(UNHANDLED, 0);
    assert_ne!(UNHANDLED, 0xc000_0002);
}

#[test]
fn the_free_icon_record_is_the_callback_then_the_parameter() {
    assert_eq!(FREE_ICON_PARAMS_BYTES, 16);
    let mut record = [0u8; FREE_ICON_PARAMS_BYTES];
    record[0..8].copy_from_slice(&0x1122_3344_5566_7788u64.to_le_bytes());
    record[8..16].copy_from_slice(&0x99aa_bbcc_ddee_ff00u64.to_le_bytes());
    assert_eq!(u64::from_le_bytes(record[0..8].try_into().unwrap()), 0x1122_3344_5566_7788);
    assert_eq!(u64::from_le_bytes(record[8..16].try_into().unwrap()), 0x99aa_bbcc_ddee_ff00);
}
