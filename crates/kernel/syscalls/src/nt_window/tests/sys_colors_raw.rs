//! System-colour index admission.
use super::*;

#[test]
fn a_negative_or_out_of_range_index_names_no_role() {
    assert_eq!(role(-1), None);
    assert_eq!(role(i32::MIN), None);
    assert_eq!(role(ipc::win32_gdi::SYSTEM_COLOR_COUNT as i32), None);
    assert_eq!(role(i32::MAX), None);
}

#[test]
fn every_documented_index_names_its_role() {
    assert_eq!(role(0), Some(SystemColor::Scrollbar));
    assert_eq!(role(2), Some(SystemColor::ActiveCaption));
    assert_eq!(role(9), Some(SystemColor::CaptionText));
    assert_eq!(role(15), Some(SystemColor::Face));
    assert_eq!(role(ipc::win32_gdi::SYSTEM_COLOR_COUNT as i32 - 1), Some(SystemColor::MenuBar));
}

#[test]
fn a_count_that_is_not_positive_changes_nothing() {
    assert!(!admitted(0));
    assert!(!admitted(-1));
    assert!(admitted(1));
}

#[test]
fn a_set_colour_reads_back_as_the_colorref_that_was_set() {
    for colorref in [0x0011_2233u32, 0x00f5_f5f5, 0x0000_00ff, 0x00ff_0000] {
        assert_eq!(crate::nt_system_color_raw::colorref(stored(colorref)), u64::from(colorref));
    }
    assert_eq!(stored(0x006a_240a), 0x000a_246a);
}
