//! The face a menu is measured with, and the cells that measurement produces.
use super::*;
use crate::win32_gdi::{nonclient_defaults, Font, GdiManager};
use crate::win32_gdi::nonclient::NONCLIENT_BYTES;

/// Byte offset of `lfMenuFont` inside the nonclient profile, and the offsets
/// of the two fields a measurement reads out of a logical font.
const MENU_FONT_AT: usize = 224;
const LF_HEIGHT: usize = 0;
const LF_WEIGHT: usize = 16;

fn field(bytes: &[u8], at: usize) -> i32 { i32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) }

/// One owner: the face the menu measurement uses is the very `lfMenuFont` a
/// caller reads out of the profile, not a second description beside it.
#[test]
fn the_menu_face_is_the_profile_s_own_menu_font() {
    let profile = nonclient_defaults(NONCLIENT_BYTES as u32).unwrap();
    let font = menu_font().unwrap();
    assert_eq!(font.height, field(&profile, MENU_FONT_AT + LF_HEIGHT));
    assert_eq!(font.weight, field(&profile, MENU_FONT_AT + LF_WEIGHT));
}

/// The band a bar claims comes from the realized face: the profile's own
/// menu height while the face fits inside it, and the face's cell once it
/// does not.
#[test]
fn the_band_follows_the_face_it_is_measured_with() {
    let short = MenuMetrics::from_face(FaceCells::uniform(5, 11, 9));
    assert_eq!((short.char_width, short.char_height, short.bar_height), (5, 11, MENU_HEIGHT + 1));
    let tall = MenuMetrics::from_face(FaceCells::uniform(15, 30, 24));
    assert_eq!((tall.char_width, tall.char_height, tall.bar_height), (15, 30, 33));
    assert!(tall.bar_height > short.bar_height, "a taller face claims a taller band");
}

/// The device context a menu draws through selects the menu face, and the
/// bar is measured on that face's own realization: one owner for the
/// layout's numbers and the glyphs drawn inside it.
#[test]
fn the_bar_is_measured_on_the_realization_of_the_face_the_dc_selects() {
    let _face = crate::win32_gdi::face_test_lock().lock();
    let mut gdi = GdiManager::new();
    let dc = gdi.create_dc(800, 600).unwrap();
    let face = gdi.menu_face().unwrap();
    gdi.select_font(dc, face).unwrap();
    let selected = gdi.selected_font(dc).unwrap();
    assert_eq!(Some(selected), menu_font());
    let realized = FaceCells::uniform(6, 15, 12);
    crate::win32_gdi::publish_realized_face(selected, realized);
    let cells = menu_bar_metrics().unwrap();
    assert_eq!(cells.cells, realized);
    assert_eq!((cells.char_width, cells.char_height), (6, 15));
}

/// The face is created once and handed back to every later paint, and a
/// deleted one is replaced rather than returned.
#[test]
fn the_menu_face_is_created_once_per_process() {
    let _face = crate::win32_gdi::face_test_lock().lock();
    let mut gdi = GdiManager::new();
    let first = gdi.menu_face().unwrap();
    assert_eq!(gdi.menu_face().unwrap(), first);
    gdi.delete_object(first).unwrap();
    assert_ne!(gdi.menu_face().unwrap(), first);
}

/// A face written through the nonclient metrics is the face every menu
/// measurement reads. Until that face is realized a bar has no metrics at
/// all, rather than a guess from its logical height; once it is, the bar is
/// measured on that realization and not on the face it replaced.
#[test]
fn a_written_menu_face_is_the_face_the_measurement_uses() {
    use crate::win32_sysparams::{parameters, NONCLIENT_FACES, NONCLIENT_MENU_FACE};
    let _face = crate::win32_gdi::face_test_lock().lock();
    let stock = menu_font().unwrap();
    // The settings store keeps every profile face at the default charset.
    let written = Font { face: syscall::nt_native_gdi::LogicalFace { charset: 1, ..syscall::nt_native_gdi::LogicalFace::NONE },
        ..Font::sized(-22, 0, 700, true) };
    assert_ne!(written, stock);
    fixture_menu_face();
    let mut faces = [[0u8; crate::win32_gdi::LOGFONTW_BYTES]; NONCLIENT_FACES];
    // Every slot keeps the stock description except the menu face, which is
    // the one this write replaces.
    for slot in faces.iter_mut() { *slot = crate::win32_gdi::FontRecord::from_font(stock).unwrap().bytes(); }
    faces[NONCLIENT_MENU_FACE] = crate::win32_gdi::FontRecord::from_font(written).unwrap().bytes();
    parameters().lock().set_nonclient_fonts(&faces);
    let read_back = menu_font();
    let unrealized = menu_bar_metrics();
    crate::win32_gdi::publish_realized_face(written, FaceCells::uniform(11, 26, 21));
    let measured = menu_bar_metrics();
    // Restore the store before anything is asserted, so one failure does not
    // leave the session-wide face written for every later reader.
    let restored = [crate::win32_gdi::FontRecord::from_font(stock).unwrap().bytes(); NONCLIENT_FACES];
    parameters().lock().set_nonclient_fonts(&restored);
    assert_eq!(read_back, Some(written), "the written face is what a menu is measured with");
    assert_eq!(unrealized, None, "an unrealized face has no menu metrics");
    let measured = measured.unwrap();
    assert_eq!(measured.char_height, 26);
    assert!(measured.bar_height > menu_bar_metrics().unwrap().bar_height, "the written face raises the band");
}

/// The menu face a theme applies in points is measured at its pixel height:
/// "8 pt" is an 11-pixel character height at 96 dpi, not an 8-pixel cell, so
/// it names the same face, and the same realization, as the stock -11 face.
#[test]
fn a_point_size_menu_face_is_measured_in_pixels() {
    use crate::win32_sysparams::{action, parameters, StructWrite};
    let _face = crate::win32_gdi::face_test_lock().lock();
    let stock = menu_font().unwrap();
    let mut points = crate::win32_gdi::FontRecord::from_font(Font::sized(8, 0, 400, false))
        .unwrap().bytes();
    points[23] = 0;
    let words = [1, 16, 16, 18, 18, 12, 15, 18, 18];
    let saved = parameters().lock().clone();
    parameters().lock().write(action::SET_NONCLIENT_METRICS, 0, Some(StructWrite { words: &words, font: Some(&points) }));
    let read_back = menu_font();
    *parameters().lock() = saved;
    assert_eq!(read_back.map(|font| font.height), Some(-11), "8 pt reads as -11 px");
    assert_eq!(read_back.map(|font| font.height), Some(stock.height), "same size as the stock -11 face");
}
