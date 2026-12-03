//! Launch closure contracts resolve through the catalog's schema namespace:
//! the UCRT contract set admits `ucrtbase.dll`, a host-specific value applies
//! to its importer only, and a hostless contract is the missing module.

use super::*;
use crate::RuntimeRequest;
use std::path::Path;

fn contracts() -> Vec<u8> {
    pe::fixture::namespace(&[
        ("api-ms-win-crt-locale-l1-1-0", &[("", "ucrtbase.dll")]),
        ("api-ms-win-core-split-l1-1-0", &[("", "kernelbase.dll"), ("kernel32.dll", "kernel32.dll")]),
        ("api-ms-win-core-gone-l1-1-0", &[]),
    ])
}

#[test]
fn dependency_names_follow_the_namespace_for_their_importer() {
    let bytes = contracts();
    let map = pe::apiset::Namespace::new(&bytes).unwrap();
    let name = |import: &[u8], importer: &[u8]| dependency_name(Some(&map), import, importer);
    assert_eq!(name(b"API-MS-WIN-CRT-LOCALE-L1-1-0.dll", b"mines.exe").unwrap(), b"ucrtbase.dll");
    assert_eq!(name(b"api-ms-win-core-split-l1-1-0.dll", b"mines.exe").unwrap(), b"kernelbase.dll");
    assert_eq!(name(b"api-ms-win-core-split-l1-1-0.dll", b"/x/KERNEL32.dll").unwrap(), b"kernel32.dll");
    assert_eq!(name(b"USER32.dll", b"mines.exe").unwrap(), b"user32.dll");
    assert!(matches!(name(b"api-ms-win-core-gone-l1-1-0.dll", b"mines.exe"),
        Err(BuildError::MissingModule { name }) if name == b"api-ms-win-core-gone-l1-1-0.dll"));
    assert_eq!(dependency_name(None, b"api-ms-win-crt-locale-l1-1-0.dll", b"mines.exe").unwrap(), b"api-ms-win-crt-locale-l1-1-0.dll");
}

fn staged_catalog() -> Option<PathBuf> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let found = ["target/artifacts/wine/x86_64-release/x86_64-windows", "target/artifacts/wine/x86_64/x86_64-windows"]
        .iter().map(|dir| root.join(dir)).find(|dir| dir.join("apisetschema.dll").is_file() && dir.join("ucrtbase.dll").is_file());
    if found.is_none() { eprintln!("SKIPPED windows-runtime import_closure: staged catalog absent under target/artifacts/wine (KI-1315)"); }
    found
}

/// A directory holding the named staged modules, so the admitted closure is
/// exactly what the test names.
fn stage(catalog: &Path, label: &str, names: &[&str]) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("oxide-apiset-{label}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    for name in names { std::os::unix::fs::symlink(catalog.join(name), dir.join(name)).unwrap(); }
    dir
}

#[test]
fn a_ucrt_linked_image_admits_ucrtbase_and_hands_over_the_schema() {
    let Some(catalog) = staged_catalog() else { return };
    let closure = ["ucrtbase.dll", "kernel32.dll", "kernelbase.dll", "ntdll.dll"];
    let with = stage(&catalog, "with", &[&closure[..], &["apisetschema.dll"]].concat());
    let image = with.join("mines.exe");
    std::fs::write(&image, pe::fixture::imports_image(b"api-ms-win-crt-locale-l1-1-0.dll")).unwrap();
    let request = RuntimeRequest::from_paths(&image, b"C:\\mines.exe", &with).unwrap();
    let names: Vec<&[u8]> = request.modules.iter().map(|module| module.name.as_ref()).collect();
    assert_eq!(names.first().copied(), Some(SCHEMA_MODULE), "the schema module leads the handed-over catalog");
    assert!(names.contains(&b"ucrtbase.dll".as_slice()), "the contract's host is admitted: {names:?}");
    assert_eq!(names.len(), closure.len() + 1);
    // Without the schema module the process has no namespace and the
    // contract is an ordinary missing module, as reported before.
    let without = stage(&catalog, "without", &closure);
    let image = without.join("mines.exe");
    std::fs::write(&image, pe::fixture::imports_image(b"api-ms-win-crt-locale-l1-1-0.dll")).unwrap();
    assert!(matches!(RuntimeRequest::from_paths(&image, b"C:\\mines.exe", &without),
        Err(BuildError::MissingModule { name }) if name == b"api-ms-win-crt-locale-l1-1-0.dll"));
    let _ = std::fs::remove_dir_all(with);
    let _ = std::fs::remove_dir_all(without);
}
