// The socket device consumes every name below it.

use super::*;

/// An open of the socket device with any remaining name — empty, a trailing
/// separator, or arbitrary elements — reaches the device itself; empty
/// elements are still invalid below a directory.
#[test]
fn names_below_the_socket_device_resolve_to_the_device() {
    let _ns = namespace_test_lock();
    let device = lookup_object(AFD_DEVICE, NtObjectType::Device).unwrap();
    for name in ["\\Device\\Afd\\", "\\Device\\Afd\\Endpoint", "\\Device\\Afd\\foobar", "\\device\\afd\\deadbeef", "\\Device\\Afd\\a\\\\b\\"] {
        assert!(resolve_symbolic_links(name).is_ok_and(|path| path.eq_ignore_ascii_case(AFD_DEVICE)), "{name}");
        let found = lookup_named(name).unwrap_or_else(|| panic!("{name} names no object"));
        assert!(Arc::ptr_eq(&found, &device), "{name}");
    }
    assert_eq!(resolve_parent_symbolic_links("\\Device\\Afd\\").as_deref(), Ok("\\Device\\Afd"));
    assert_eq!(resolve_symbolic_links("\\Device\\"), Err(SymbolicLinkResolutionError::InvalidPath));
    assert_eq!(resolve_symbolic_links("\\Device\\\\Afd"), Err(SymbolicLinkResolutionError::InvalidPath));
    assert_eq!(resolve_parent_symbolic_links("\\Device\\Null\\"), Err(SymbolicLinkResolutionError::InvalidPath));
    assert_eq!(lookup_as("\\Device\\Null\\x", true).err(), Some(NameLookupError::NameNotFound));
}
