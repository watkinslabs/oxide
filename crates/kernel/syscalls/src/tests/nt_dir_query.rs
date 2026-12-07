use super::*;
use alloc::string::String;
use alloc::vec::Vec;

fn w(s: &str) -> Vec<u16> { s.encode_utf16().collect() }

/// First entry a single-name search returns from `listing`, skipping the dot
/// entries at a drive root, as the user-mode find-first walk consumes it.
fn find_first<'a>(listing: &[&'a str], name: &str, root: bool) -> Option<&'a str> {
    let mask = w(name);
    listing.iter().copied()
        .filter(|entry| matches(entry, &mask))
        .find(|entry| !(root && (*entry == "." || *entry == "..")))
}

/// The long-path walk process creation runs over an absolute image name:
/// each component is searched for by its own name in its parent and replaced
/// by the returned entry. An unfiltered enumeration answers every search with
/// the directory's first entry, turning `system32\services.exe` into `.\.` and
/// the image name into the `windows` directory.
#[test]
fn single_name_search_returns_that_entry_so_the_image_path_survives() {
    let c_root = [".", "..", "windows", "users", "ProgramData"];
    let windows = [".", "..", "Fonts", "system32", "temp", "win.ini"];
    let system32 = [".", "..", "kernel32.dll", "services.exe", "wineboot.exe"];
    let mut path = String::from(r"C:");
    for (listing, component, root) in [(&c_root[..], "windows", true), (&windows[..], "system32", false),
                                       (&system32[..], "services.exe", false)] {
        path.push('\\');
        path.push_str(find_first(listing, component, root).expect("component exists"));
    }
    assert_eq!(path, r"C:\windows\system32\services.exe");
}

#[test]
fn a_literal_mask_matches_case_insensitively_and_nothing_else() {
    assert!(matches("System32", &w("system32")));
    assert!(matches("SERVICES.EXE", &w("services.exe")));
    assert!(!matches("system", &w("system32")));
    assert!(!matches("system32x", &w("system32")));
    assert!(!matches(".", &w("system32")));
}

#[test]
fn star_and_question_follow_nt_wildcard_rules() {
    assert!(matches("notepad.exe", &w("*")));
    assert!(matches("notepad.exe", &w("*.exe")));
    assert!(matches("a.b.exe", &w("*.exe")));
    assert!(!matches("notepad.dll", &w("*.exe")));
    assert!(matches("abc", &w("a?c")));
    assert!(!matches("ac", &w("a?c")));
    assert!(matches("abc", &w("a*")));
}

/// The DOS wildcards user mode substitutes for `*.*`, `?` and `.`.
#[test]
fn dos_wildcards_treat_the_final_dot_specially() {
    assert!(matches("readme", &w("<\"*")));
    assert!(matches("a.txt", &w("<\"*")));
    assert!(matches("a.txt", &w("<.txt")));
    assert!(!matches("a.txt", &w("<.doc")));
    assert!(matches("ab", &w("ab>")));
    assert!(matches("ab.c", &w("ab>.c")));
    assert!(matches("abc", &w("ab>")));
}

#[test]
fn dot_dot_matches_as_dot() {
    assert!(matches("..", &w(".")));
    assert!(matches(".", &w(".")));
    assert!(!matches("..", &w("..")));
}
