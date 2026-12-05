use super::reported_parent;

#[test]
fn the_reported_parent_is_the_creation_parent() {
    assert_eq!(reported_parent(40, 77), 40);
    assert_eq!(reported_parent(0, 77), 77);
}
