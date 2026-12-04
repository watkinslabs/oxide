//! `PEB.ApiSetMap`: the catalog's namespace bytes mapped read-only, verbatim,
//! and resolvable by a consumer that reads only the mapped page.

use super::super::{build, layout::{PEB_API_SET_MAP_OFF, PEB_OFF}, EnvironmentInput};
use std::{eprintln, path::PathBuf, vec::Vec};
use vmm::{AddressSpace, VmaBacking, VmaProt};

fn input<'a>(api_set: Option<pe::apiset::Namespace<'a>>) -> EnvironmentInput<'a> {
    EnvironmentInput { debug: None, image_base: 0x1400_0000, image_size: 0x5000, image_path: "C:\\app.exe",
        command_line: "app.exe", environment: &[], process_id: 1, thread_id: 1, api_set }
}

/// The mapped bytes a user-mode loader reads through the published pointer.
fn published(as_: &AddressSpace, peb: u64) -> Option<Vec<u8>> {
    let vma = as_.find_vma(hal::UserVirtAddr::new(peb)?)?;
    let VmaBacking::KernelBytes { data, off } = vma.backing else { return None };
    let at = (peb - vma.start.as_u64()) as usize + off + PEB_OFF;
    let map = u64::from_le_bytes(data[at + PEB_API_SET_MAP_OFF..at + PEB_API_SET_MAP_OFF + 8].try_into().ok()?);
    if map == 0 { return Some(Vec::new()); }
    let vma = as_.find_vma(hal::UserVirtAddr::new(map)?)?;
    assert_eq!(vma.start.as_u64(), map, "the map starts its own mapping");
    assert_eq!(vma.prot, VmaProt::READ, "the map is read-only");
    let VmaBacking::KernelBytes { data, off } = vma.backing else { return None };
    Some(data[off..].to_vec())
}

#[test]
fn a_process_without_a_namespace_publishes_a_null_map() {
    let as_ = AddressSpace::new(0x20_000).unwrap();
    let env = build(&input(None), &as_).unwrap();
    assert_eq!(env.api_set_map, 0);
    assert_eq!(published(&as_, env.peb.as_u64()).unwrap(), Vec::<u8>::new());
}

#[test]
fn the_namespace_is_published_verbatim_and_read_only() {
    let mut empty = Vec::new();
    for field in [6u32, 28, 0, 0, 28, 28, 31] { empty.extend(field.to_le_bytes()); }
    let map = pe::apiset::Namespace::new(&empty).unwrap();
    let as_ = AddressSpace::new(0x20_000).unwrap();
    let env = build(&input(Some(map)), &as_).unwrap();
    assert_ne!(env.api_set_map, 0);
    let bytes = published(&as_, env.peb.as_u64()).unwrap();
    assert_eq!(&bytes[..empty.len()], empty.as_slice());
    assert!(bytes[empty.len()..].iter().all(|byte| *byte == 0));
}

#[test]
fn the_shipped_schema_resolves_through_the_published_map() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let Some(blob) = ["target/artifacts/wine/x86_64-release/x86_64-windows", "target/artifacts/wine/x86_64/x86_64-windows"]
        .iter().find_map(|dir| std::fs::read(root.join(dir).join("apisetschema.dll")).ok()) else {
        eprintln!("SKIPPED exec process_env api_set: staged apisetschema.dll absent under target/artifacts/wine (KI-1315)");
        return;
    };
    let map = pe::apiset::Namespace::from_schema_image(&blob).unwrap();
    let as_ = AddressSpace::new(0x20_000).unwrap();
    let env = build(&input(Some(map)), &as_).unwrap();
    let bytes = published(&as_, env.peb.as_u64()).unwrap();
    let seen = pe::apiset::Namespace::new(&bytes).expect("published map is a v6 namespace");
    assert_eq!(seen.count(), map.count());
    assert_eq!(seen.redirect(b"api-ms-win-crt-locale-l1-1-0.dll", None),
        pe::apiset::Redirect::Module(b"ucrtbase.dll".as_slice().into()));
}
