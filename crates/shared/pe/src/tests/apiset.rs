//! API-set namespace: schema v6 decode, contract redirection, host-specific
//! values, presence, and the shipped schema module.

use super::*;
use std::{borrow::ToOwned, eprintln, path::PathBuf, vec::Vec};

fn units(text: &str) -> Vec<u16> { text.encode_utf16().collect() }

pub(crate) use crate::fixture::namespace;

fn sample() -> Vec<u8> {
    namespace(&[
        ("api-ms-win-crt-locale-l1-1-0", &[("", "ucrtbase.dll")]),
        ("api-ms-win-core-synch-l1-2-1", &[("", "kernelbase.dll")]),
        ("api-ms-win-core-hosted-l1-1-0", &[("", "kernelbase.dll"), ("kernel32.dll", "kernel32.dll")]),
        ("api-ms-win-deprecated-apis-legacy-l1-1-0", &[]),
        ("ext-ms-win-ntuser-window-l1-1-4", &[("", "user32.dll")]),
    ])
}

fn module(map: &Namespace<'_>, name: &[u8], host: Option<&[u8]>) -> Option<Vec<u8>> {
    match map.redirect(name, host) { Redirect::Module(name) => Some(name.into_owned()), Redirect::NoHost => None }
}

#[test]
fn contracts_redirect_to_their_default_host_case_insensitively_with_or_without_extension() {
    let bytes = sample();
    let map = Namespace::new(&bytes).unwrap();
    assert_eq!(map.count(), 5);
    assert_eq!(module(&map, b"api-ms-win-crt-locale-l1-1-0.dll", None).unwrap(), b"ucrtbase.dll");
    assert_eq!(module(&map, b"API-MS-WIN-CRT-LOCALE-L1-1-0.DLL", None).unwrap(), b"ucrtbase.dll");
    assert_eq!(module(&map, b"api-ms-win-crt-locale-l1-1-0", None).unwrap(), b"ucrtbase.dll");
    assert_eq!(module(&map, b"ext-ms-win-ntuser-window-l1-1-4.dll", None).unwrap(), b"user32.dll");
}

#[test]
fn the_hash_ignores_the_final_version_component() {
    let bytes = sample();
    let map = Namespace::new(&bytes).unwrap();
    // The stored contract is -l1-2-1; an import of -l1-2-0 hashes the same
    // prefix and loads the same host.
    assert_eq!(module(&map, b"api-ms-win-core-synch-l1-2-0.dll", None).unwrap(), b"kernelbase.dll");
    assert_eq!(module(&map, b"api-ms-win-core-synch-l1-3-0.dll", None).unwrap(), b"api-ms-win-core-synch-l1-3-0.dll");
}

#[test]
fn a_host_specific_value_applies_only_to_that_importer() {
    let bytes = sample();
    let map = Namespace::new(&bytes).unwrap();
    assert_eq!(module(&map, b"api-ms-win-core-hosted-l1-1-0.dll", Some(b"KERNEL32.DLL")).unwrap(), b"kernel32.dll");
    assert_eq!(module(&map, b"api-ms-win-core-hosted-l1-1-0.dll", Some(b"app.exe")).unwrap(), b"kernelbase.dll");
    assert_eq!(module(&map, b"api-ms-win-core-hosted-l1-1-0.dll", Some(b"kernel32")).unwrap(), b"kernelbase.dll");
    assert_eq!(module(&map, b"api-ms-win-core-hosted-l1-1-0.dll", None).unwrap(), b"kernelbase.dll");
}

#[test]
fn names_outside_the_namespace_load_as_written_and_hostless_contracts_fail() {
    let bytes = sample();
    let map = Namespace::new(&bytes).unwrap();
    assert_eq!(map.redirect(b"user32.dll", None), Redirect::Module(b"user32.dll".as_slice().into()));
    assert_eq!(map.redirect(b"api-ms-win-unknown-l1-1-0.dll", None), Redirect::Module(b"api-ms-win-unknown-l1-1-0.dll".as_slice().into()));
    assert_eq!(map.redirect(b"api-ms-win-deprecated-apis-legacy-l1-1-0.dll", None), Redirect::NoHost);
    assert_eq!(super::super::apiset::redirect(None, b"api-ms-win-crt-locale-l1-1-0.dll", None),
        Redirect::Module(b"api-ms-win-crt-locale-l1-1-0.dll".as_slice().into()));
}

#[test]
fn presence_requires_the_exact_stored_name_and_a_default_host() {
    let bytes = sample();
    let map = Namespace::new(&bytes).unwrap();
    assert_eq!(map.presence(&units("api-ms-win-crt-locale-l1-1-0")), Ok((true, true)));
    assert_eq!(map.presence(&units("API-MS-WIN-CRT-LOCALE-L1-1-0")), Ok((true, true)));
    assert_eq!(map.presence(&units("api-ms-win-core-synch-l1-2-0")), Ok((false, false)));
    assert_eq!(map.presence(&units("api-ms-win-deprecated-apis-legacy-l1-1-0")), Ok((true, false)));
    assert_eq!(map.presence(&units("api-ms-win-nothing-l1-1-0")), Ok((false, false)));
    assert_eq!(map.presence(&units("api-ms-win-crt-locale-l1-1-0.dll")), Err(PresenceError::InvalidParameter));
    assert_eq!(map.presence(&units("kernel32")), Err(PresenceError::InvalidParameter));
    assert_eq!(map.presence(&units("api-")), Err(PresenceError::InvalidParameter));
    assert_eq!(super::super::apiset::presence(None, &units("api-ms-win-crt-locale-l1-1-0")), Ok((false, false)));
}

#[test]
fn malformed_namespaces_are_refused() {
    let good = sample();
    let mut version = good.clone(); version[0] = 5;
    assert_eq!(Namespace::new(&version).err(), Some(Error::Einval));
    assert_eq!(Namespace::new(&good[..good.len() - 1]).err(), Some(Error::Einval));
    let mut table = good.clone(); table[20..24].copy_from_slice(&(good.len() as u32).to_le_bytes());
    assert_eq!(Namespace::new(&table).err(), Some(Error::Einval));
    assert_eq!(Namespace::new(&good[..8]).err(), Some(Error::Einval));
}

fn staged_schema() -> Option<Vec<u8>> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../..");
    for dir in ["target/artifacts/wine/x86_64-release/x86_64-windows", "target/artifacts/wine/x86_64/x86_64-windows"] {
        if let Ok(bytes) = std::fs::read(root.join(dir).join("apisetschema.dll")) { return Some(bytes); }
    }
    eprintln!("SKIPPED pe apiset: staged apisetschema.dll absent under target/artifacts/wine (KI-1315)");
    None
}

#[test]
fn the_shipped_schema_module_resolves_crt_core_and_extension_contracts() {
    let Some(blob) = staged_schema() else { return };
    let map = Namespace::from_schema_image(&blob).expect("shipped schema carries a v6 .apiset section");
    assert!(map.count() > 600, "shipped namespace holds the full contract set, found {}", map.count());
    for (contract, host) in [
        ("api-ms-win-crt-locale-l1-1-0.dll", "ucrtbase.dll"),
        ("api-ms-win-crt-runtime-l1-1-0.dll", "ucrtbase.dll"),
        ("api-ms-win-core-synch-l1-2-0.dll", "kernelbase.dll"),
        ("api-ms-win-core-console-l1-1-0.dll", "kernelbase.dll"),
        ("api-ms-win-core-kernel32-private-l1-1-2.dll", "kernel32.dll"),
        ("ext-ms-win-ntuser-window-l1-1-0.dll", "user32.dll"),
    ] {
        assert_eq!(module(&map, contract.as_bytes(), Some(b"app.exe")), Some(host.as_bytes().to_owned()), "{contract}");
    }
    assert_eq!(map.redirect(b"api-ms-win-deprecated-apis-legacy-l1-1-0.dll", None), Redirect::NoHost);
    assert_eq!(map.presence(&units("api-ms-win-crt-locale-l1-1-0")), Ok((true, true)));
    let mut catalog = crate::catalog::ModuleCatalog::new();
    catalog.add(b"apisetschema.dll", &blob).unwrap();
    assert_eq!(catalog.api_set().unwrap().bytes(), map.bytes());
}

#[test]
fn the_catalog_refuses_a_schema_module_without_a_namespace() {
    let mut catalog = crate::catalog::ModuleCatalog::new();
    assert_eq!(catalog.add(b"apisetschema.dll", &crate::tests::image()), Err(Error::Enoexec));
    assert!(catalog.api_set().is_none());
}
