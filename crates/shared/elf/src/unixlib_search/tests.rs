use super::*;

fn search() -> UnixlibSearch {
    UnixlibSearch::new(b"/opt/wine/x86_64-unix/", &[b"/opt/wine/x86_64-unix", b"/lib64", b"/usr/lib64"]).unwrap()
}

#[test]
fn module_names_take_the_unix_suffix_in_place_of_the_last_extension() {
    assert_eq!(unix_object_name(b"ws2_32.dll").unwrap(), b"ws2_32.so");
    assert_eq!(unix_object_name(b"WS2_32.DLL").unwrap(), b"ws2_32.so");
    assert_eq!(unix_object_name(b"win32u").unwrap(), b"win32u.so");
    assert_eq!(unix_object_name(b"winevulkan.so").unwrap(), b"winevulkan.so");
    assert_eq!(unix_object_name(b"C:\\windows\\system32\\bcrypt.dll").unwrap(), b"bcrypt.so");
    assert_eq!(unix_object_name(b"a.b.dll").unwrap(), b"a.b.so");
}

#[test]
fn names_without_a_loadable_stem_are_refused() {
    assert_eq!(unix_object_name(b""), None);
    assert_eq!(unix_object_name(b".dll"), None);
    assert_eq!(unix_object_name(b"dir\\"), None);
    assert_eq!(unix_object_name(&[b'a', 0xc3, b'.', b'd']), None);
    assert_eq!(unix_object_name(b"a\0b.dll"), None);
}

#[test]
fn a_module_library_resolves_in_the_module_directory_only() {
    let search = search();
    assert_eq!(search.module_path(b"ws2_32.so").unwrap(), b"/opt/wine/x86_64-unix/ws2_32.so");
    assert_eq!(search.module_path(b"win32u.so").unwrap(), b"/opt/wine/x86_64-unix/win32u.so");
    assert_eq!(search.module_path(b"../x.so"), None);
}

#[test]
fn dependencies_search_library_directories_in_recorded_order() {
    let paths = search().dependency_paths(b"libc.so.6");
    let expect: [&[u8]; 3] = [b"/opt/wine/x86_64-unix/libc.so.6", b"/lib64/libc.so.6", b"/usr/lib64/libc.so.6"];
    assert_eq!(paths.len(), expect.len());
    for (path, want) in paths.iter().zip(expect) { assert_eq!(path.as_slice(), want); }
}

#[test]
fn a_dependency_naming_a_path_is_not_searched() {
    assert_eq!(search().dependency_paths(b"/lib64/ld-linux-x86-64.so.2"), alloc::vec![b"/lib64/ld-linux-x86-64.so.2".to_vec()]);
    assert!(search().dependency_paths(b"sub/libx.so").is_empty());
}

#[test]
fn the_wire_form_round_trips_and_rejects_malformed_lists() {
    let search = search();
    assert_eq!(UnixlibSearch::decode(&search.encode()).unwrap(), search);
    assert_eq!(UnixlibSearch::decode(b""), Err(SearchError::Empty));
    assert_eq!(UnixlibSearch::decode(b"relative\0/lib64"), Err(SearchError::NotAbsolute));
    assert_eq!(UnixlibSearch::decode(b"/unix\0\0/lib64"), Err(SearchError::Empty));
    let mut many = alloc::vec::Vec::new();
    for _ in 0..MAX_UNIXLIB_DIRS { many.extend_from_slice(b"/d\0"); }
    many.extend_from_slice(b"/d");
    assert_eq!(UnixlibSearch::decode(&many), Err(SearchError::TooMany));
}
