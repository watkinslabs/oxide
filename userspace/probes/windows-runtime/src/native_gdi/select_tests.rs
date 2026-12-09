use super::*;
use super::super::face_bytes::FaceBytes;
use super::super::font_list::FontList;

/// A request for bold italic realized on a regular face synthesizes both
/// styles and says so; the same request on the bold italic face synthesizes
/// nothing. Each realization keeps the cache number it was given.
#[test]
fn a_realization_reports_the_styles_its_face_lacks_and_one_cache_number() {
    let dir = "/usr/share/fonts/liberation-mono-fonts";
    let mut list = FontList::new();
    for file in ["LiberationMono-Regular.ttf", "LiberationMono-BoldItalic.ttf"] {
        let bytes = std::fs::read(format!("{dir}/{file}")).unwrap();
        let metas = super::super::face_meta::parse(&bytes, false);
        list.add(metas, Arc::new(FaceBytes::Owned(bytes)), &file.encode_utf16().collect::<Vec<_>>(), 0, 0);
    }
    let faces = list.faces();
    let key = Key { face: LogicalFace::NONE, height: -13, width: 0, weight: 700, italic: 1 };
    let realize = |face: &Face| build(matching::Choice { face: face.clone(), name: face.family.clone(), charset: 0, codepage: 1252 }, &key).unwrap();
    let regular = realize(faces.iter().find(|f| !f.meta.bold()).unwrap());
    let bold_italic = realize(faces.iter().find(|f| f.meta.bold()).unwrap());
    assert_eq!(regular.simulations, SIMULATED_BOLD | SIMULATED_ITALIC);
    assert_eq!(bold_italic.simulations, 0);
    assert_ne!(regular.cache_num, bold_italic.cache_num);
}
