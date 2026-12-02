//! The face a menu is measured with, and the cells that measurement produces.
use super::*;
use crate::win32_gdi::{nonclient_defaults, GdiManager};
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

/// A logical width of zero asks the face to choose its own aspect ratio. Read
/// as a literal pixel advance it measures every label at one column, which is
/// what the profile's menu font carries.
#[test]
fn a_face_that_names_no_width_is_measured_at_half_its_cell() {
    let font = menu_font().unwrap();
    assert_eq!(font.width, 0, "the profile's menu font leaves its width to the face");
    let metrics = font_text_metrics(Some(font));
    assert_eq!(metrics.height, font.height.abs());
    assert_eq!(metrics.character_width, font.height.abs() / 2);
    assert_ne!(metrics.character_width, 1, "a width of zero is not a one-pixel advance");
}

/// A width the caller asked for is still the advance.
#[test]
fn a_named_width_is_the_advance() {
    let metrics = font_text_metrics(Some(Font { height: 20, width: 10, weight: 400, italic: false }));
    assert_eq!((metrics.height, metrics.character_width), (20, 10));
}

/// The band a bar claims comes from the measurement: the profile's own menu
/// height while the face fits inside it, and the face's cell once it does not.
#[test]
fn the_band_follows_the_face_it_is_measured_with() {
    let short = menu_metrics(Some(Font { height: -11, width: 0, weight: 400, italic: false }));
    assert_eq!((short.char_width, short.char_height, short.bar_height), (5, 11, MENU_HEIGHT + 1));
    let tall = menu_metrics(Some(Font { height: -30, width: 0, weight: 400, italic: false }));
    assert_eq!((tall.char_width, tall.char_height, tall.bar_height), (15, 30, 33));
    assert!(tall.bar_height > short.bar_height, "a taller face claims a taller band");
}

/// The cells the bar is measured with are the ones the selected face reports
/// through the device-context query, so a caller measuring the same label
/// through `GetTextExtentPoint32W` gets the layout's own numbers.
#[test]
fn the_measurement_and_the_selected_face_s_extent_are_one_owner() {
    let _face = crate::win32_gdi::face_test_lock().lock();
    let mut gdi = GdiManager::new();
    let dc = gdi.create_dc(800, 600).unwrap();
    let face = gdi.menu_face().unwrap();
    gdi.select_font(dc, face).unwrap();
    let cells = menu_bar_metrics();
    assert_eq!(gdi.text_metrics(dc).unwrap().character_width, cells.char_width);
    assert_eq!(gdi.text_metrics(dc).unwrap().height, cells.char_height);
    assert_eq!(gdi.text_extent(dc, 6).unwrap().width, cells.char_width * 6);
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
/// measurement reads. Storing one and measuring with another leaves a client
/// that set a menu font with a bar laid out on the face it replaced.
#[test]
fn a_written_menu_face_is_the_face_the_measurement_uses() {
    use crate::win32_sysparams::{parameters, NONCLIENT_FACES, NONCLIENT_MENU_FACE};
    let _face = crate::win32_gdi::face_test_lock().lock();
    let stock = menu_font().unwrap();
    let written = Font { height: -22, width: 0, weight: 700, italic: true };
    assert_ne!(written, stock);
    let mut faces = [[0u8; crate::win32_gdi::LOGFONTW_BYTES]; NONCLIENT_FACES];
    // Every slot keeps the stock description except the menu face, which is
    // the one this write replaces.
    for slot in faces.iter_mut() { *slot = crate::win32_gdi::FontRecord::from_font(stock).unwrap().bytes(); }
    faces[NONCLIENT_MENU_FACE] = crate::win32_gdi::FontRecord::from_font(written).unwrap().bytes();
    parameters().lock().set_nonclient_fonts(&faces);
    let read_back = menu_font();
    let measured = menu_metrics(read_back);
    // Restore the store before anything is asserted, so one failure does not
    // leave the session-wide face written for every later reader.
    let restored = [crate::win32_gdi::FontRecord::from_font(stock).unwrap().bytes(); NONCLIENT_FACES];
    parameters().lock().set_nonclient_fonts(&restored);
    assert_eq!(read_back, Some(written), "the written face is what a menu is measured with");
    assert_eq!(measured.char_height, written.height.abs());
    assert!(measured.bar_height > menu_metrics(Some(stock)).bar_height, "the written face raises the band");
}

/// The menu face a theme applies in points is measured at its pixel height:
/// "8 pt" is an 11-pixel character height at 96 dpi, not an 8-pixel cell.
#[test]
fn a_point_size_menu_face_is_measured_in_pixels() {
    use crate::win32_sysparams::{action, parameters, StructWrite};
    let _face = crate::win32_gdi::face_test_lock().lock();
    let stock = menu_font().unwrap();
    let mut points = crate::win32_gdi::FontRecord::from_font(Font { height: 8, width: 0, weight: 400, italic: false })
        .unwrap().bytes();
    points[23] = 0;
    let words = [1, 16, 16, 18, 18, 12, 15, 18, 18];
    let saved = parameters().lock().clone();
    parameters().lock().write(action::SET_NONCLIENT_METRICS, 0, Some(StructWrite { words: &words, font: Some(&points) }));
    let read_back = menu_font();
    let measured = menu_metrics(read_back);
    let metrics = crate::win32_gdi::font_text_metrics(read_back);
    *parameters().lock() = saved;
    assert_eq!(read_back.map(|font| font.height), Some(-11), "8 pt reads as -11 px");
    assert_eq!(metrics.ascent + metrics.descent, 11);
    assert_eq!(measured.char_height, stock.height.abs(), "same size as the stock -11 face");
}
