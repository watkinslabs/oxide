use super::*;
use super::super::face_meta;
use super::super::test_fonts::{fnt, sfnt, Outline};

pub(in crate::native_gdi) fn add(list: &mut FontList, bytes: Vec<u8>, path: &str) -> u32 {
    let metas = face_meta::parse(&bytes, true);
    list.add(metas, Arc::new(FaceBytes::Owned(bytes)), &path.encode_utf16().collect::<Vec<_>>(), 0, 0, 0)
}

fn utf16(text: &str) -> Vec<u16> { text.encode_utf16().collect() }

#[test]
fn families_sort_defaults_first_then_by_name_and_faces_by_style() {
    let mut list = FontList::new();
    add(&mut list, sfnt(&Outline { family: "Zeta", ..Outline::default() }), "/z.ttf");
    add(&mut list, sfnt(&Outline { family: "Alpha", style: "Bold", selection: 0x20, weight: 700, ..Outline::default() }), "/ab.ttf");
    add(&mut list, sfnt(&Outline { family: "Alpha", ..Outline::default() }), "/a.ttf");
    add(&mut list, sfnt(&Outline { family: "Liberation Sans", ..Outline::default() }), "/l.ttf");
    list.reorder([&["Arial", "Liberation Sans", "x"], &["a", "b", "c"], &["a", "b", "c"]]);
    let order: Vec<(String, String)> = list.faces().iter().map(|f| (String::from_utf16(&f.family).unwrap(), String::from_utf16(&f.meta.style).unwrap())).collect();
    assert_eq!(order, [("Liberation Sans".into(), "Regular".into()), ("Alpha".into(), "Regular".into()),
        ("Alpha".into(), "Bold".into()), ("Zeta".into(), "Regular".into())]);
}

#[test]
fn an_equal_face_from_the_same_file_takes_a_reference_and_removal_drops_it() {
    let mut list = FontList::new();
    let bytes = fnt("System", 16, 13, 3, 700, 0, 32, &[7]);
    assert_eq!(add(&mut list, bytes.clone(), "/fonts/vgasys.fon"), 1);
    add(&mut list, bytes.clone(), "/fonts/vgasys.fon");
    assert_eq!(list.faces().len(), 1);
    let other_size = fnt("System", 20, 16, 4, 700, 0, 32, &[9]);
    add(&mut list, other_size, "/fonts/big.fon");
    assert_eq!(list.family_faces(&utf16("system")).len(), 2, "a bitmap face of another size is another face");
    assert!(list.remove_path(&utf16("/fonts/vgasys.fon"), 0));
    assert_eq!(list.faces().len(), 2, "one reference remains");
    assert!(list.remove_path(&utf16("/fonts/vgasys.fon"), 0));
    assert_eq!(list.faces().len(), 1);
}

#[test]
fn a_double_byte_face_is_listed_again_as_a_vertical_family() {
    let mut list = FontList::new();
    assert_eq!(add(&mut list, sfnt(&Outline { family: "Gothic", csb0: 0x0002_0001, ..Outline::default() }), "/g.ttf"), 2);
    let names = list.family_names();
    assert_eq!(names, [utf16("Gothic"), utf16("@Gothic")]);
    assert_eq!(list.family_faces(&utf16("@Gothic"))[0].full_name(), utf16("@Gothic Regular"));
}

#[test]
fn substitutes_match_any_charset_or_their_own_and_the_first_entry_wins() {
    let mut list = FontList::new();
    list.add_subst(Subst { from: utf16("MS Shell Dlg"), from_charset: -1, to: utf16("Tahoma"), to_charset: -1 });
    list.add_subst(Subst { from: utf16("ms shell dlg"), from_charset: -1, to: utf16("Other"), to_charset: -1 });
    list.add_subst(Subst { from: utf16("System"), from_charset: 238, to: utf16("System"), to_charset: 238 });
    assert_eq!(list.subst(&utf16("MS SHELL DLG"), 0).unwrap().to, utf16("Tahoma"));
    assert!(list.subst(&utf16("System"), 0).is_none());
    assert_eq!(list.subst(&utf16("System"), 238).unwrap().to_charset, 238);
}
