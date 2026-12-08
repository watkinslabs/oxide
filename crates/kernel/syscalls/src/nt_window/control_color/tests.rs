use super::*;
use alloc::vec::Vec;
use ipc::win32_gdi::{GdiManager, GdiError, Rect};
use std::cell::RefCell;

#[test]
fn control_color_edit_returns_actual_brush_and_fills_clipped_pixels() {
    let state = RefCell::new(GdiManager::new());
    let dc = state.borrow_mut().create_dc(4, 3).unwrap();
    state.borrow_mut().set_text_attribute(dc, TextAttribute::Foreground, 0x123456).unwrap();
    state.borrow_mut().set_text_attribute(dc, TextAttribute::Background, 0xabcdef).unwrap();
    state.borrow_mut().set_text_attribute(dc, TextAttribute::BackgroundMode, 1).unwrap();
    let before = state.borrow().text_state(dc).unwrap();
    let brush = apply(WM_CTLCOLOREDIT, |field, color| state.borrow_mut().set_text_attribute(dc, field, color),
        SystemColor::color, |role| state.borrow_mut().system_brush(role)).unwrap() as u32;
    let after = state.borrow().text_state(dc).unwrap();
    assert_eq!((after.attributes.foreground, after.attributes.background), (0, 0xffffff));
    assert_eq!(after.attributes.background_mode, before.attributes.background_mode);
    assert_eq!(after.font, before.font);
    assert_eq!(state.borrow().selected_object(dc, ipc::win32_gdi::TYPE_BRUSH), Some(ipc::win32_gdi::stock_object(0).unwrap().handle));
    let mut owner = state.borrow_mut();
    owner.select_brush(dc, brush).unwrap();
    owner.intersect_clip_rect(dc, Rect { left: 1, top: 1, right: 3, bottom: 3 }).unwrap();
    owner.pat_blt(dc, 0, 0, 4, 3, 0x00f00021).unwrap();
    assert_eq!(owner.pixels(dc).unwrap(), &[0,0,0,0, 0,0xffffff,0xffffff,0, 0,0xffffff,0xffffff,0]);
}

#[test]
fn control_color_roles_and_failed_dc_still_return_system_brush() {
    for message in [WM_CTLCOLOREDIT, WM_CTLCOLORLISTBOX] { assert_eq!(role(message), Some(SystemColor::Window)); }
    for message in [WM_CTLCOLORMSGBOX, WM_CTLCOLORBTN, WM_CTLCOLORDLG, WM_CTLCOLORSTATIC] { assert_eq!(role(message), Some(SystemColor::Face)); }
    let calls = RefCell::new(Vec::new());
    assert_eq!(apply(WM_CTLCOLOREDIT, |field, color| {
        calls.borrow_mut().push((field, color)); Err::<u32, _>(GdiError::NoSuchObject)
    }, SystemColor::color, |_| Ok(0x100040)), Some(0x100040));
    assert_eq!(*calls.borrow(), [(TextAttribute::Foreground, 0), (TextAttribute::Background, 0xffffff)]);
    assert_eq!(apply(WM_CTLCOLOREDIT, |_, _| Ok::<u32, ()>(0), SystemColor::color, |_| Err(())), Some(0));
    assert_eq!(apply(0x1337, |_, _| -> Result<u32, ()> { panic!("unclaimed changed DC") }, SystemColor::color,
        |_| panic!("unclaimed allocated brush")), None);
    assert_eq!(role(0x137), None);
}

#[test]
fn control_color_text_and_background_follow_the_current_session_colours() {
    let mut table = ipc::win32_gdi::SystemColorTable::new();
    table.set(SystemColor::Face, 0x00f5_f5f5);
    table.set(SystemColor::WindowText, 0x0012_3456);
    let state = RefCell::new(GdiManager::new());
    let dc = state.borrow_mut().create_dc(2, 2).unwrap();
    let brush = apply(WM_CTLCOLORSTATIC, |field, color| state.borrow_mut().set_text_attribute(dc, field, color),
        |role| table.value(role), |role| state.borrow_mut().system_brush_value(role, table.value(role))).unwrap() as u32;
    let text = state.borrow().text_state(dc).unwrap().attributes;
    // The attributes hold the COLORREFs of the session colours the brush carries.
    assert_eq!((text.foreground, text.background), (0x0056_3412, 0x00f5_f5f5));
    assert_eq!(state.borrow().brush_style(brush, 0), Ok(ipc::win32_gdi::BrushStyle::Solid(0x00f5_f5f5)));
}
