use super::*;

const ENTRY: &str = "oxide-windows-executable.desktop";

/// A rebuilt directory maps the PE type to the staged entry in the cache,
/// replacing a stale cache that named only the archive manager.
#[test]
fn the_rebuilt_cache_maps_the_pe_type_to_the_oxide_entry() {
    let dir = std::env::temp_dir().join(format!("oxide-desktop-db-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir); fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join(ENTRY), super::super::entries::pe_handler_entry()).unwrap();
    fs::write(dir.join("org.gnome.FileRoller.desktop"),
        "[Desktop Entry]\nType=Application\nName=Archive\nExec=sh %U\nMimeType=application/x-ms-dos-executable;application/zip;\n").unwrap();
    fs::write(dir.join(MIME_CACHE), "[MIME Cache]\napplication/x-ms-dos-executable=org.gnome.FileRoller.desktop;\n").unwrap();
    regenerate(&dir).unwrap();
    let cache = fs::read_to_string(dir.join(MIME_CACHE)).unwrap();
    let line = cache.lines().find(|l| l.starts_with("application/x-ms-dos-executable=")).unwrap();
    assert!(line.split(['=', ';']).any(|e| e == ENTRY), "{line}");
    let _ = fs::remove_dir_all(&dir);
}
