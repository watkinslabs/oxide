use super::*;

const MIME: &str = "application/x-ms-dos-executable";
const ENTRY: &str = "oxide-windows-executable.desktop";

/// A rebuilt directory maps the PE type to the staged entry in the cache and
/// makes it the default ahead of the distribution's archive manager.
#[test]
fn the_rebuilt_cache_maps_the_pe_type_to_the_oxide_entry() {
    let dir = std::env::temp_dir().join(format!("oxide-desktop-db-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir); fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join(ENTRY), super::super::pe_handler_entry()).unwrap();
    fs::write(dir.join("org.gnome.FileRoller.desktop"),
        "[Desktop Entry]\nType=Application\nName=Archive\nExec=sh %U\nMimeType=application/x-ms-dos-executable;application/zip;\n").unwrap();
    // The stale cache an image carries: the archive manager only.
    fs::write(dir.join(MIME_CACHE), "[MIME Cache]\napplication/x-ms-dos-executable=org.gnome.FileRoller.desktop;\n").unwrap();
    fs::write(dir.join("gnome-mimeapps.list"), "[Default Applications]\napplication/x-ms-dos-executable=org.gnome.FileRoller.desktop;\n").unwrap();
    regenerate(&dir, MIME, ENTRY).unwrap();
    let cache = fs::read_to_string(dir.join(MIME_CACHE)).unwrap();
    let line = cache.lines().find(|l| l.starts_with("application/x-ms-dos-executable=")).unwrap();
    assert!(line.split(['=', ';']).any(|e| e == ENTRY), "{line}");
    let list = fs::read_to_string(dir.join("gnome-mimeapps.list")).unwrap();
    assert!(list.contains(&format!("{MIME}={ENTRY};org.gnome.FileRoller.desktop;")), "{list}");
    assert!(!dir.join("mimeapps.list").exists(), "a list the image lacks is not invented");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn the_default_is_set_once_and_kept_in_the_default_section() {
    let text = "[Default Applications]\na/b=x.desktop;\n[Added Associations]\nmime/x=y.desktop;\n";
    assert_eq!(prefer_default(text, "mime/x", "o.desktop"),
        "[Default Applications]\na/b=x.desktop;\nmime/x=o.desktop;\n[Added Associations]\nmime/x=y.desktop;\n");
    assert_eq!(prefer_default("[Default Applications]\nmime/x=o.desktop;z.desktop;\n", "mime/x", "o.desktop"),
        "[Default Applications]\nmime/x=o.desktop;z.desktop;\n");
    assert_eq!(prefer_default("", "mime/x", "o.desktop"), "[Default Applications]\nmime/x=o.desktop;\n");
}
