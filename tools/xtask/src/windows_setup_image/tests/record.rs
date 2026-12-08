use super::current;

#[test]
fn an_absent_record_installs() { assert!(!current(None, 1_757_376_000)); }

#[test]
fn the_installed_mtime_is_current_and_any_other_installs() {
    assert!(current(Some("1757376000\n"), 1_757_376_000));
    assert!(!current(Some("1757376001\n"), 1_757_376_000));
    assert!(!current(Some(""), 1_757_376_000), "an empty record reads as 0");
    assert!(!current(Some("x1757376000"), 1_757_376_000));
    assert!(current(Some("  1757376000 trailing"), 1_757_376_000), "leading space skipped, digits end the value");
}

#[test]
fn a_disabled_record_never_reinstalls() { assert!(current(Some("disable\n"), 7)); }
