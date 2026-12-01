use super::*;
use alloc::string::String;
use alloc::vec::Vec;

fn w(s: &str) -> Vec<u16> { s.encode_utf16().collect() }

/// First entry a single-name search returns from `listing`, skipping the dot
/// entries at a drive root, as the user-mode find-first walk consumes it.
fn find_first<'a>(listing: &[&'a str], name: &str, root: bool) -> Option<&'a str> {
    let p = plan(None, Some(w(name)), true);
    listing.iter().copied()
        .filter(|entry| admits(p.mask.as_deref(), entry))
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

#[test]
fn no_mask_admits_every_entry() {
    assert!(admits(None, "."));
    assert!(admits(None, "anything"));
}

#[test]
fn first_query_fixes_the_filter_and_rewinds() {
    assert_eq!(plan(None, Some(w("a*")), false), QueryPlan { mask: Some(w("a*")), rewind: true, fresh: true });
    assert_eq!(plan(None, Some(Vec::new()), false), QueryPlan { mask: None, rewind: true, fresh: true });
    assert_eq!(plan(None, None, false), QueryPlan { mask: None, rewind: true, fresh: true });
}

#[test]
fn later_queries_ignore_a_new_name_unless_restarting_with_it() {
    assert_eq!(plan(Some(Some(w("a*"))), Some(w("b*")), false), QueryPlan { mask: Some(w("a*")), rewind: false, fresh: false });
    assert_eq!(plan(Some(Some(w("a*"))), None, true), QueryPlan { mask: Some(w("a*")), rewind: true, fresh: false });
    assert_eq!(plan(Some(Some(w("a*"))), Some(w("b*")), true), QueryPlan { mask: Some(w("b*")), rewind: true, fresh: false });
    assert_eq!(plan(Some(None), Some(w("b*")), true), QueryPlan { mask: Some(w("b*")), rewind: true, fresh: false });
    assert_eq!(plan(Some(None), Some(w("b*")), false), QueryPlan { mask: None, rewind: false, fresh: false });
}

#[test]
fn empty_result_status_distinguishes_no_match_from_exhaustion() {
    assert_eq!(empty_status(true), STATUS_NO_SUCH_FILE);
    assert_eq!(empty_status(false), STATUS_NO_MORE_FILES);
}
