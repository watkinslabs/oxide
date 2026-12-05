use super::*;

#[test]
fn a_launch_without_an_endpoint_refuses_rather_than_reporting_an_empty_registry() {
    assert_eq!(no_endpoint_status(), 0xc000_0022);
    assert_ne!(no_endpoint_status(), 0);
    assert_ne!(no_endpoint_status(), 0xc000_0034);
}

