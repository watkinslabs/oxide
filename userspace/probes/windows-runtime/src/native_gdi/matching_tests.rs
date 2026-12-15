use super::*;
use std::sync::Arc;
use super::super::face_bytes::FaceBytes;
use super::super::face_meta;
use super::super::font_list::{FontList, Subst};
use super::super::test_fonts::{fnt, sfnt, Outline};

fn utf16(text: &str) -> Vec<u16> { text.encode_utf16().collect() }

fn add(list: &mut FontList, bytes: Vec<u8>, path: &str) {
    let metas = face_meta::parse(&bytes, true);
    list.add(metas, Arc::new(FaceBytes::Owned(bytes)), &utf16(path), 0, 0, 0);
}

/// The installed shape the reference lists: the system bitmap face, a
/// two-size bitmap family, outline defaults, a substitute target and a
/// symbol face.
fn installed() -> FontList {
    let mut list = FontList::new();
    add(&mut list, fnt("System", 16, 13, 3, 700, 0, 32, &[7, 8, 9]), "/w/vgasys.fon");
    add(&mut list, fnt("MS Sans Serif", 13, 11, 2, 400, 0, 32, &[5]), "/w/sserife13.fon");
    add(&mut list, fnt("MS Sans Serif", 16, 13, 3, 400, 0, 32, &[7]), "/w/sserife16.fon");
    add(&mut list, sfnt(&Outline { family: "Liberation Sans", ..Outline::default() }), "/u/ls.ttf");
    add(&mut list, sfnt(&Outline { family: "Liberation Sans", style: "Bold", weight: 700, selection: 0x20, ..Outline::default() }), "/u/lsb.ttf");
    add(&mut list, sfnt(&Outline { family: "Liberation Mono", fixed: true, ..Outline::default() }), "/u/lm.ttf");
    add(&mut list, sfnt(&Outline { family: "Tahoma", ..Outline::default() }), "/w/tahoma.ttf");
    add(&mut list, sfnt(&Outline { family: "Marlett", csb0: 0x8000_0000, ..Outline::default() }), "/w/marlett.ttf");
    list.reorder([&DEFAULT_SANS, &DEFAULT_FIXED, &DEFAULT_SERIF]);
    list.add_subst(Subst { from: utf16("MS Shell Dlg"), from_charset: -1, to: utf16("Tahoma"), to_charset: -1 });
    list
}

fn want(name: &str, height: i32, charset: u8) -> Want {
    Want { face: LogicalFace::named(name, charset, 0), height, weight: 400, italic: false, can_use_bitmap: true }
}

fn family(choice: &Choice) -> String { String::from_utf16(&choice.face.family).unwrap() }

#[test]
fn the_system_face_is_the_bitmap_system_font_not_an_outline_face() {
    let list = installed();
    let choice = select(&list, &want("System", -12, DEFAULT_CHARSET), 1252).unwrap();
    assert_eq!(family(&choice), "System");
    assert!(!choice.face.meta.scalable, "System realizes as the bitmap face");
    assert_eq!((choice.charset, choice.codepage), (0, 1252), "a default-charset request takes the ANSI charset the face carries");
    assert_eq!(choice.name, utf16("System"));
    assert_eq!(bitmap_scale(-12, 16, 3), 1);
}

#[test]
fn an_outline_only_request_skips_bitmap_faces() {
    let list = installed();
    let mut request = want("System", -12, DEFAULT_CHARSET);
    request.can_use_bitmap = false;
    let choice = select(&list, &request, 1252).unwrap();
    assert!(choice.face.meta.scalable);
    assert_eq!(family(&choice), "Liberation Sans", "the Swiss default answers a face the request cannot use");
}

#[test]
fn a_bitmap_family_answers_the_size_nearest_without_exceeding_the_request() {
    let list = installed();
    for (height, expected) in [(-11, 13), (-12, 13), (-13, 16), (-20, 16), (13, 13), (15, 13), (16, 16)] {
        let choice = select(&list, &want("MS Sans Serif", height, 0), 1252).unwrap();
        assert_eq!(choice.face.meta.size.height, expected, "height {height}");
    }
}

#[test]
fn a_substituted_face_reports_the_requested_name() {
    let list = installed();
    let choice = select(&list, &want("MS Shell Dlg", -11, DEFAULT_CHARSET), 1252).unwrap();
    assert_eq!(family(&choice), "Tahoma");
    assert_eq!(choice.name, utf16("MS Shell Dlg"));
}

#[test]
fn a_symbol_face_named_with_the_default_charset_realizes_with_the_symbol_charset() {
    let list = installed();
    let choice = select(&list, &want("Marlett", -11, DEFAULT_CHARSET), 1252).unwrap();
    assert_eq!((family(&choice).as_str(), choice.charset, choice.codepage), ("Marlett", SYMBOL_CHARSET, 42));
    let named_symbol = select(&list, &want("Symbol", -11, 0), 1252).unwrap();
    assert_eq!(named_symbol.charset, SYMBOL_CHARSET, "the Symbol face name forces the symbol charset");
}

#[test]
fn an_unknown_face_falls_back_by_pitch_and_family_and_bold_selects_the_bold_face() {
    let list = installed();
    let fixed = select(&list, &Want { face: LogicalFace::named("No Such Face", 0, 0x31), ..want("", -12, 0) }, 1252).unwrap();
    assert_eq!(family(&fixed), "Liberation Mono");
    let bold = select(&list, &Want { weight: 700, ..want("Liberation Sans", -12, 0) }, 1252).unwrap();
    assert_eq!(String::from_utf16(&bold.face.meta.style).unwrap(), "Bold");
    let unnamed = select(&list, &want("", 0, DEFAULT_CHARSET), 1252).unwrap();
    assert_eq!(family(&unnamed), "Liberation Sans");
}

#[test]
fn bitmap_rows_scale_by_whole_multiples_delayed_near_the_next() {
    for (height, scale) in [(0, 1), (16, 1), (20, 1), (28, 1), (29, 2), (32, 2), (-26, 2), (44, 3), (45, 3), (48, 3)] {
        assert_eq!(bitmap_scale(height, 16, 3), scale, "height {height}");
    }
}
