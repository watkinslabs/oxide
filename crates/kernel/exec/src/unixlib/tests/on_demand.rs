//! On-demand Unix library resolution against the installed Wine Unix objects.
//!
//! The fixtures are real shipped objects read from the host; a host without
//! them reports the skip on stderr and checks nothing.

use alloc::vec::Vec;
use super::{resolve_load_context, LoadError};

const UNIX_DIRS: [&str; 2] = ["/usr/lib64/wine/x86_64-unix", "/usr/lib/wine/x86_64-unix"];
const SYSTEM_DIRS: [&[u8]; 2] = [b"/lib64", b"/usr/lib64"];

fn unix_dir() -> Option<&'static str> {
    if !cfg!(target_arch = "x86_64") { return None; }
    let found = UNIX_DIRS.into_iter().find(|dir| std::path::Path::new(dir).join("ws2_32.so").is_file());
    if found.is_none() { std::eprintln!("skip: no installed Wine x86_64-unix directory"); }
    found
}

fn search(dir: &str, extra_first: Option<&[u8]>) -> elf::UnixlibSearch {
    let mut dirs: Vec<&[u8]> = Vec::new();
    if let Some(extra) = extra_first { dirs.push(extra); }
    dirs.push(dir.as_bytes());
    dirs.extend_from_slice(&SYSTEM_DIRS);
    elf::UnixlibSearch::new(dir.as_bytes(), &dirs).unwrap()
}

fn host_read(path: &[u8]) -> Option<Vec<u8>> { std::fs::read(core::str::from_utf8(path).ok()?).ok() }

#[test]
fn a_module_other_than_win32u_resolves_with_its_closure() {
    let Some(dir) = unix_dir() else { return };
    let context = resolve_load_context(&search(dir, None), b"ws2_32.so", host_read).expect("ws2_32.so resolves on demand");
    let root = context.objects.last().unwrap();
    assert_eq!(root.name, b"ws2_32.so");
    assert_eq!(root.path, alloc::format!("{dir}/ws2_32.so").into_bytes());
    for needed in [&b"ntdll.so"[..], b"libc.so.6", b"ld-linux-x86-64.so.2"] {
        assert!(context.objects.iter().any(|object| object.name == needed), "closure lacks {}", core::str::from_utf8(needed).unwrap());
    }
    let ntdll = context.objects.iter().find(|object| object.name == b"ntdll.so").unwrap();
    assert_eq!(ntdll.path, alloc::format!("{dir}/ntdll.so").into_bytes());
}

#[test]
fn a_missing_library_is_not_loadable() {
    let Some(dir) = unix_dir() else { return };
    assert_eq!(resolve_load_context(&search(dir, None), b"no_such_module.so", host_read).unwrap_err(), LoadError::Enoexec);
}

#[test]
fn a_missing_dependency_aborts_the_whole_load() {
    let Some(dir) = unix_dir() else { return };
    let without_libc = |path: &[u8]| if path.ends_with(b"/libc.so.6") { None } else { host_read(path) };
    assert_eq!(resolve_load_context(&search(dir, None), b"ws2_32.so", without_libc).unwrap_err(), LoadError::Enoexec);
}

#[test]
fn dependencies_take_the_first_directory_in_search_order() {
    let Some(dir) = unix_dir() else { return };
    // A library directory ahead of the system ones shadows the system copy.
    let shadow: &[u8] = b"/oxide-test-shadow";
    let mut probes: Vec<Vec<u8>> = Vec::new();
    let reader = |path: &[u8]| {
        probes.push(path.to_vec());
        if let Some(rest) = path.strip_prefix(shadow) { return if rest == b"/libc.so.6" { host_read(b"/lib64/libc.so.6") } else { None }; }
        host_read(path)
    };
    let context = resolve_load_context(&search(dir, Some(shadow)), b"ws2_32.so", reader).unwrap();
    let libc = context.objects.iter().find(|object| object.name == b"libc.so.6").unwrap();
    assert_eq!(libc.path, b"/oxide-test-shadow/libc.so.6");
    // The root is never searched for in library directories.
    assert_eq!(probes.first().unwrap(), &alloc::format!("{dir}/ws2_32.so").into_bytes());
    assert!(!probes.iter().any(|probe| probe.as_slice() == b"/oxide-test-shadow/ws2_32.so"));
}
