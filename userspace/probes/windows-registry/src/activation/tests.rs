//! Socket activation variable contract.
use super::*;

#[test]
fn only_this_process_with_one_descriptor_adopts_the_listener() {
    assert_eq!(passed(None, None, 7), Passed::None);
    assert_eq!(passed(Some("7"), None, 7), Passed::None);
    assert_eq!(passed(Some("8"), Some("1"), 7), Passed::None, "variables inherited from a parent name another process");
    assert_eq!(passed(Some("7"), Some("1"), 7), Passed::One(FIRST_FD));
    assert_eq!(passed(Some("7"), Some("2"), 7), Passed::Invalid, "the unit passes exactly one listener");
    assert_eq!(passed(Some("7"), Some("0"), 7), Passed::Invalid);
    assert_eq!(passed(Some("x"), Some("1"), 7), Passed::Invalid);
}
