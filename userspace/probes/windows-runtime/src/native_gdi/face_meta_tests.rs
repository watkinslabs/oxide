use super::*;
use super::super::test_fonts::{fnt, sfnt, Outline};

fn text(units: &[u16]) -> String { String::from_utf16(units).unwrap() }

#[test]
fn a_bitmap_record_lists_its_face_size_signature_and_bold_fixup() {
    let meta = bitmap(&fnt("System", 16, 13, 3, 700, 0, 32, &[7, 8])).unwrap();
    assert_eq!((text(&meta.family), text(&meta.style), text(&meta.full)), ("System".into(), "Regular".into(), "System Regular".into()));
    assert_eq!(meta.ntm_flags, NTM_BOLD, "weight 700 is bold above normal, though the record's style is regular");
    assert_eq!((meta.weight, meta.scalable, meta.pitch_and_family), (FW_BOLD, false, 0x21));
    assert_eq!((meta.size.height, meta.size.internal_leading), (16, 3));
    assert_eq!(meta.fs[4], FS_LATIN1);
    let regular = bitmap(&fnt("Fixedsys", 15, 12, 3, 400, 0, 32, &[8])).unwrap();
    assert_eq!((regular.ntm_flags, regular.weight), (NTM_REGULAR, FW_NORMAL));
    let symbol = bitmap(&fnt("Marlett", 16, 13, 3, 400, 2, 32, &[8])).unwrap();
    assert_eq!(symbol.fs[4], FS_SYMBOL);
}

#[test]
fn an_outline_face_reports_names_style_signature_and_its_pitch_byte() {
    let bold_italic = outline(&sfnt(&Outline { family: "Test Serif", style: "Bold Italic", weight: 700, selection: 0x21,
        panose: [2, 2, 6, 3, 5, 4, 5, 2, 3, 4], ..Outline::default() })).unwrap();
    assert_eq!(text(&bold_italic.family), "Test Serif");
    assert_eq!(bold_italic.ntm_flags, NTM_BOLD | NTM_ITALIC);
    assert_eq!((bold_italic.weight, bold_italic.scalable), (700, true));
    // Proportional, serif cove: variable pitch (the inverted bit), roman, vector, TrueType.
    assert_eq!(bold_italic.pitch_and_family, 0x01 | 0x10 | 0x02 | 0x04);
    let mono = outline(&sfnt(&Outline { family: "Test Mono", fixed: true, panose: [2, 7, 3, 9, 2, 2, 5, 2, 4, 4], ..Outline::default() })).unwrap();
    assert_eq!(mono.pitch_and_family, 0x30 | 0x02 | 0x04, "a fixed face is modern with the pitch bit clear");
    let symbol = outline(&sfnt(&Outline { family: "Test Symbol", csb0: FS_SYMBOL, ..Outline::default() })).unwrap();
    assert_eq!(symbol.csb0(), FS_SYMBOL);
}

#[test]
fn a_file_lists_bitmap_faces_only_when_bitmaps_are_admitted() {
    let record = fnt("System", 16, 13, 3, 700, 0, 32, &[7]);
    assert_eq!(parse(&record, true).len(), 1);
    assert!(parse(&record, false).is_empty());
    assert_eq!(parse(&sfnt(&Outline::default()), false).len(), 1);
    assert!(parse(b"not a font file", true).is_empty());
}
