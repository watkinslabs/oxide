//! NtGdiGetAndSetDCDword method table.
use super::*;

#[test]
fn every_reference_method_names_its_field_and_others_none() {
    assert_eq!(method(8), Some(Method::MapMode));
    assert_eq!(method(100), Some(Method::BkColor));
    assert_eq!(method(101), Some(Method::BkMode));
    assert_eq!(method(102), Some(Method::TextColor));
    assert_eq!(method(103), Some(Method::DcBrushColor));
    assert_eq!(method(104), Some(Method::DcPenColor));
    assert_eq!(method(105), Some(Method::GraphicsMode));
    assert_eq!(method(106), Some(Method::Rop2));
    assert_eq!(method(107), Some(Method::TextAlign));
    for unknown in [0, 7, 9, 99, 108, u32::MAX] { assert_eq!(method(unknown), None, "{unknown}"); }
}
