use super::*;
use super::super::test_fonts::{fnt, sfnt, Outline};

fn folders(root: &Path) -> Folders {
    let windows = root.join("windows"); let data = root.join("data"); let system = root.join("system");
    for dir in [&windows, &data, &system] { std::fs::create_dir_all(dir).unwrap(); }
    Folders { windows, data, system: vec![system] }
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("oxide-font-init-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

#[test]
fn code_page_defaults_load_the_system_bitmap_fonts_and_substitutes_from_the_registry() {
    let root = scratch("defaults");
    let folders = folders(&root);
    std::fs::write(folders.data.join("vgasys.fon"), fnt("System", 16, 13, 3, 700, 0, 32, &[7])).unwrap();
    std::fs::write(folders.data.join("sserife.fon"), fnt("MS Sans Serif", 13, 11, 2, 400, 0, 32, &[5])).unwrap();
    std::fs::write(folders.data.join("ignored.fon"), fnt("Ignored", 13, 11, 2, 400, 0, 32, &[5])).unwrap();
    std::fs::write(folders.data.join("tahoma.ttf"), sfnt(&Outline { family: "Tahoma", ..Outline::default() })).unwrap();
    std::fs::write(folders.system[0].join("ls.ttf"), sfnt(&Outline { family: "Liberation Sans", ..Outline::default() })).unwrap();
    let mut registry = MemoryRegistry::default();
    let list = build(&mut registry, &folders, 1252, 437, 96);
    assert_eq!(registry.string(HARDWARE_FONTS, "FONTS.FON").as_deref(), Some("vgasys.fon"));
    assert_eq!(registry.string(WINNT_FONTS, "MS Sans Serif").as_deref(), Some("sserife.fon"));
    assert_eq!(registry.string(SUBSTITUTES, "MS Shell Dlg").as_deref(), Some("Tahoma"));
    assert_eq!(registry.string(WINE_FONTS, "Codepages").as_deref(), Some("1252,437"));
    let families: Vec<String> = list.family_names().iter().map(|n| String::from_utf16(n).unwrap()).collect();
    assert_eq!(families, ["Liberation Sans", "MS Sans Serif", "System", "Tahoma"],
        "registry-named bitmap files load; a bitmap file only in a font folder does not");
    assert!(list.subst(&"ms shell dlg".encode_utf16().collect::<Vec<_>>(), 0).is_some());
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn unchanged_code_pages_and_resolution_leave_the_registry_alone() {
    let root = scratch("unchanged");
    let folders = folders(&root);
    let mut registry = MemoryRegistry::default();
    build(&mut registry, &folders, 1252, 437, 96);
    registry.set_string(HARDWARE_FONTS, "FONTS.FON", "custom.fon");
    build(&mut registry, &folders, 1252, 437, 96);
    assert_eq!(registry.string(HARDWARE_FONTS, "FONTS.FON").as_deref(), Some("custom.fon"));
    build(&mut registry, &folders, 1251, 866, 96);
    assert_eq!(registry.string(HARDWARE_FONTS, "FONTS.FON").as_deref(), Some("vgasysr.fon"));
    assert_eq!(registry.string(SUBSTITUTES, "System,0").as_deref(), Some("System,204"));
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn substitutes_between_charsets_or_onto_the_default_charset_are_refused() {
    let root = scratch("subst");
    let folders = folders(&root);
    let mut registry = MemoryRegistry::default();
    registry.set_string(SUBSTITUTES, "Plain", "Target");
    registry.set_string(SUBSTITUTES, "Cross,0", "Target,204");
    registry.set_string(SUBSTITUTES, "Mismatch,161", "Target,204");
    registry.set_string(SUBSTITUTES, "Default", "Target,1");
    let list = build(&mut registry, &folders, 1252, 437, 96);
    let has = |name: &str, charset: i32| list.subst(&name.encode_utf16().collect::<Vec<_>>(), charset).is_some();
    assert!(has("Plain", 0) && has("Cross", 0));
    assert!(!has("Mismatch", 161) && !has("Default", 0));
    let _ = std::fs::remove_dir_all(&root);
}
