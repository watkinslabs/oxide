use super::may_map;

#[test]
fn a_top_level_waits_for_presented_pixels() {
    assert!(!may_map(true, true, 10, 10, false));
    assert!(may_map(true, true, 10, 10, true));
}

#[test]
fn a_child_never_waits_for_its_own_frame() { assert!(may_map(false, true, 10, 10, false)); }

#[test]
fn hidden_or_empty_windows_never_map() {
    for toplevel in [false, true] {
        assert!(!may_map(toplevel, false, 10, 10, true));
        assert!(!may_map(toplevel, true, 0, 10, true));
        assert!(!may_map(toplevel, true, 10, 0, true));
    }
}

#[test]
fn a_partial_surface_is_complete_only_once_committed() {
    use super::complete;
    assert!(!complete(true, false, false), "one partial frame of a burst is not the window");
    assert!(complete(true, false, true), "the committed burst is the window");
    assert!(complete(true, true, false), "frames covering every pixel are the window");
    assert!(!complete(false, false, true), "a commit with nothing presented shows nothing");
}
