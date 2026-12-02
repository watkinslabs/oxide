use super::*;

#[test]
fn absent_endpoint_is_only_the_declared_sentinel() {
    assert_eq!(classify(NO_ENDPOINT), Endpoint::Absent);
    assert_eq!(NO_ENDPOINT, -1);
}

#[test]
fn other_negative_descriptors_reject_the_handoff() {
    for raw in [-2, -3, i32::MIN] {
        assert_eq!(classify(raw), Endpoint::Rejected(0xc000_000d), "raw={raw}");
    }
}

#[test]
fn nonnegative_descriptors_are_resolved_in_the_caller_table() {
    for raw in [0, 1, 3, i32::MAX] {
        assert_eq!(classify(raw), Endpoint::Descriptor(raw), "raw={raw}");
    }
}

#[test]
fn a_launch_without_an_endpoint_refuses_rather_than_reporting_an_empty_registry() {
    assert_eq!(no_endpoint_status(), 0xc000_0022);
    assert_ne!(no_endpoint_status(), 0);
    assert_ne!(no_endpoint_status(), 0xc000_0034);
}

#[test]
fn a_descriptor_that_is_not_a_socket_is_a_parameter_error() {
    assert_eq!(not_a_socket_status(), 0xc000_000d);
}

#[test]
fn the_service_address_is_the_connected_peers_name() {
    assert_eq!(service_address(Some(Some(b"/run/registry".to_vec()))), Ok(b"/run/registry".to_vec()));
    assert_eq!(service_address(Some(Some(b"\0abstract".to_vec()))), Ok(b"\0abstract".to_vec()));
}

#[test]
fn a_launch_whose_children_could_not_reach_its_service_is_refused() {
    assert_eq!(service_address(None), Err(not_a_socket_status()));
    assert_eq!(service_address(Some(None)), Err(0xc000_000d));
    assert_eq!(service_address(Some(Some(alloc::vec::Vec::new()))), Err(0xc000_000d));
}
