//! Launch catalog staging: who binds a root image's imports.

use super::*;
use crate::RuntimeRequest;

/// Section RVA and file offset of the single `.text` section.
const SECTION_RVA: u32 = 0x1000;
const SECTION_FILE: usize = 0x400;
const OPT: usize = 0x98;
/// Ordinal only the v6 common-controls module exports.
const COMCTL32_V6_ORDINAL: u16 = 381;
const RT_MANIFEST: u32 = 24;
const CREATEPROCESS_MANIFEST_ID: u32 = 1;
const LANG_EN_US: u32 = 0x409;
const IMAGE_ORDINAL_FLAG64: u64 = 1 << 63;
const MANIFEST: &[u8] = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
<dependency><dependentAssembly><assemblyIdentity type="win32" name="Microsoft.Windows.Common-Controls" version="6.0.0.0" processorArchitecture="*" publicKeyToken="6595b64144ccf1df" language="*"/></dependentAssembly></dependency>
</assembly>"#;

enum Thunk<'a> { Ordinal(u16), Name(&'a [u8]) }

fn put32(b: &mut [u8], at: usize, value: u32) { b[at..at + 4].copy_from_slice(&value.to_le_bytes()); }
fn put64(b: &mut [u8], at: usize, value: u64) { b[at..at + 8].copy_from_slice(&value.to_le_bytes()); }

/// PE32+ with one executable section, optionally one import descriptor and
/// the process manifest resource.
fn image(import: Option<(&[u8], Thunk<'_>)>, manifest: bool) -> Vec<u8> {
    let mut b = vec![0u8; 0x1000];
    b[..2].copy_from_slice(b"MZ"); put32(&mut b, 0x3c, 0x80);
    b[0x80..0x84].copy_from_slice(b"PE\0\0"); b[0x84..0x86].copy_from_slice(&pe::IMAGE_FILE_MACHINE_AMD64.to_le_bytes());
    b[0x86..0x88].copy_from_slice(&1u16.to_le_bytes()); b[0x94..0x96].copy_from_slice(&240u16.to_le_bytes());
    b[OPT..OPT + 2].copy_from_slice(&pe::IMAGE_NT_OPTIONAL_HDR64_MAGIC.to_le_bytes());
    put32(&mut b, OPT + 16, SECTION_RVA);
    put32(&mut b, OPT + 32, 0x1000); put32(&mut b, OPT + 36, 0x200);
    put32(&mut b, OPT + 56, 0x3000); put32(&mut b, OPT + 60, 0x400);
    put32(&mut b, OPT + 108, 16);
    b[0x188..0x190].copy_from_slice(b".text\0\0\0");
    put32(&mut b, 0x190, 0x800); put32(&mut b, 0x194, SECTION_RVA);
    put32(&mut b, 0x198, 0x800); put32(&mut b, 0x19c, SECTION_FILE as u32);
    put32(&mut b, 0x1a4, u32::from_le_bytes((pe::SectionFlags::MEM_READ | pe::SectionFlags::MEM_EXECUTE).to_le_bytes()));
    let at = |rva_off: u32| SECTION_FILE + rva_off as usize;
    if let Some((dll, thunk)) = import {
        // Descriptor at +0x100, lookup table +0x140, address table +0x160,
        // DLL name +0x180, hint/name +0x1c0.
        put32(&mut b, OPT + 120, SECTION_RVA + 0x100); put32(&mut b, OPT + 124, 40);
        put32(&mut b, at(0x100), SECTION_RVA + 0x140); put32(&mut b, at(0x10c), SECTION_RVA + 0x180); put32(&mut b, at(0x110), SECTION_RVA + 0x160);
        let entry = match thunk {
            Thunk::Ordinal(ordinal) => IMAGE_ORDINAL_FLAG64 | ordinal as u64,
            Thunk::Name(name) => { b[at(0x1c2)..at(0x1c2) + name.len()].copy_from_slice(name); (SECTION_RVA + 0x1c0) as u64 }
        };
        put64(&mut b, at(0x140), entry); put64(&mut b, at(0x160), entry);
        b[at(0x180)..at(0x180) + dll.len()].copy_from_slice(dll);
    }
    if manifest {
        // type 24 -> id 1 -> language -> data entry at +0x460, bytes at +0x480.
        put32(&mut b, OPT + 128, SECTION_RVA + 0x400); put32(&mut b, OPT + 132, 0x80 + MANIFEST.len() as u32);
        for (dir, id, next) in [(0x400u32, RT_MANIFEST, 0x80000000 | 0x20), (0x420, CREATEPROCESS_MANIFEST_ID, 0x80000000 | 0x40), (0x440, LANG_EN_US, 0x60)] {
            b[at(dir + 14)..at(dir + 16)].copy_from_slice(&1u16.to_le_bytes());
            put32(&mut b, at(dir + 16), id); put32(&mut b, at(dir + 20), next);
        }
        put32(&mut b, at(0x460), SECTION_RVA + 0x480); put32(&mut b, at(0x464), MANIFEST.len() as u32);
        b[at(0x480)..at(0x480) + MANIFEST.len()].copy_from_slice(MANIFEST);
    }
    b
}

/// Fresh directory holding `files`, plus the root image `app.exe` beside it.
fn fixture(tag: &str, files: &[(&str, Vec<u8>)], root: Vec<u8>) -> (PathBuf, PathBuf, PathBuf) {
    let base = std::env::temp_dir().join(format!("oxide-launch-catalog-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let dlls = base.join("dlls"); fs::create_dir_all(&dlls).unwrap();
    for (name, bytes) in files { fs::write(dlls.join(name), bytes).unwrap(); }
    let app = base.join("app.exe"); fs::write(&app, root).unwrap();
    (base, dlls, app)
}

const NPP: &[u8] = br"C:\Program Files\Notepad++\notepad++.exe";

#[test]
fn synthetic_root_carries_the_manifest_and_the_v6_ordinal_import() {
    let raw = image(Some((b"COMCTL32.dll", Thunk::Ordinal(COMCTL32_V6_ORDINAL))), true);
    let parsed = pe::parse(&raw).unwrap();
    let imports = parsed.imports().unwrap();
    assert_eq!(imports.len(), 1); assert_eq!(imports[0].name, b"COMCTL32.dll");
    assert!(matches!(parsed.import_thunks(&imports[0]).unwrap().as_slice(), [pe::ImportThunk::Ordinal(COMCTL32_V6_ORDINAL)]));
    let at = SECTION_FILE + 0x480;
    assert_eq!(&raw[at..at + MANIFEST.len()], MANIFEST);
}

#[test]
fn manifest_bound_v6_import_is_left_to_the_runtime_loader() {
    // The flat-name comctl32 exports no ordinal 381; only the side-by-side
    // assembly the manifest selects does. The runtime loader binds it.
    let root = image(Some((b"COMCTL32.dll", Thunk::Ordinal(COMCTL32_V6_ORDINAL))), true);
    let (base, dlls, app) = fixture("v6", &[("ntdll.dll", image(None, false)), ("comctl32.dll", image(None, false))], root.clone());
    let request = RuntimeRequest::from_paths(&app, NPP, &dlls).unwrap();
    let names: Vec<&[u8]> = request.modules.iter().map(|module| module.name.as_ref()).collect();
    assert_eq!(names, [b"ntdll.dll".as_slice()], "the runtime module alone: no import is pre-bound");
    assert_eq!(request.image.as_ref(), root.as_slice(), "the manifest reaches the loader unchanged");
    assert_eq!(request.abi().module_count, 1);
    fs::remove_dir_all(base).unwrap();
}

#[test]
fn app_local_import_absent_from_the_runtime_directory_is_not_refused() {
    let root = image(Some((b"SciLexer.dll", Thunk::Name(b"Scintilla_DirectFunction"))), false);
    let (base, dlls, app) = fixture("applocal", &[("ntdll.dll", image(None, false))], root);
    assert!(RuntimeRequest::from_paths(&app, NPP, &dlls).is_ok());
    fs::remove_dir_all(base).unwrap();
}

#[test]
fn kernel_bound_catalog_names_the_launched_root_as_the_failing_importer() {
    let root = image(Some((b"COMCTL32.dll", Thunk::Ordinal(COMCTL32_V6_ORDINAL))), true);
    let (base, dlls, app) = fixture("kernel", &[("comctl32.dll", image(None, false))], root);
    match RuntimeRequest::from_paths(&app, NPP, &dlls) {
        Err(BuildError::UnresolvedImport { module, dll, symbol }) => {
            assert_eq!(module, b"notepad++.exe");
            assert_eq!(dll, b"COMCTL32.dll");
            assert_eq!(symbol, COMCTL32_V6_ORDINAL.to_le_bytes());
        }
        other => panic!("expected the kernel-bound graph to refuse the v5 binding, got {:?}", other.err()),
    }
    fs::remove_dir_all(base).unwrap();
}

#[test]
fn binder_is_the_runtime_exactly_when_the_catalog_holds_the_runtime_module() {
    let mut available = HashMap::new();
    available.insert(b"comctl32.dll".to_vec(), PathBuf::from("/x/comctl32.dll"));
    assert_eq!(binder(&available), Binder::Kernel);
    available.insert(RUNTIME_MODULE.to_vec(), PathBuf::from("/x/ntdll.dll"));
    assert_eq!(binder(&available), Binder::Runtime);
}

#[test]
fn windows_base_name_is_the_last_component() {
    assert_eq!(windows_base_name(NPP), b"notepad++.exe");
    assert_eq!(windows_base_name(b"C:/apps/SumatraPDF.exe"), b"SumatraPDF.exe");
    assert_eq!(windows_base_name(b"app.exe"), b"app.exe");
}

// Contract names resolve through the catalog's schema namespace (`31p`§4).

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
    if found.is_none() { eprintln!("SKIPPED windows-runtime launch_catalog: staged catalog absent under target/artifacts/wine (KI-1315)"); }
    found
}

/// A directory holding the named files: staged catalog modules by symlink,
/// synthetic ones by content.
fn stage(label: &str, staged: &[(&Path, &str)], synthetic: &[(&str, Vec<u8>)]) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("oxide-apiset-{label}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    for (catalog, name) in staged { std::os::unix::fs::symlink(catalog.join(name), dir.join(name)).unwrap(); }
    for (name, bytes) in synthetic { std::fs::write(dir.join(name), bytes).unwrap(); }
    dir
}

fn names(request: &RuntimeRequest) -> Vec<Vec<u8>> { request.modules.iter().map(|module| module.name.to_vec()).collect() }

#[test]
fn a_kernel_bound_ucrt_image_admits_its_contract_host_through_the_schema() {
    let Some(catalog) = staged_catalog() else { return };
    let root = pe::fixture::imports_image(b"api-ms-win-crt-locale-l1-1-0.dll");
    let host = ("ucrtbase.dll", pe::fixture::image());
    let with = stage("kernel-with", &[(&catalog, "apisetschema.dll")], &[host.clone(), ("mines.exe", root.clone())]);
    let request = RuntimeRequest::from_paths(&with.join("mines.exe"), b"C:\\mines.exe", &with).unwrap();
    assert_eq!(names(&request), [SCHEMA_MODULE.to_vec(), b"ucrtbase.dll".to_vec()]);
    // Without the schema module the process has no namespace and the
    // contract is an ordinary missing module: the reported failure before.
    let without = stage("kernel-without", &[], &[host, ("mines.exe", root)]);
    assert!(matches!(RuntimeRequest::from_paths(&without.join("mines.exe"), b"C:\\mines.exe", &without),
        Err(BuildError::MissingModule { name }) if name == b"api-ms-win-crt-locale-l1-1-0.dll"));
    let _ = std::fs::remove_dir_all(with);
    let _ = std::fs::remove_dir_all(without);
}

#[test]
fn a_runtime_bound_launch_hands_the_schema_over_with_the_runtime_module() {
    let Some(catalog) = staged_catalog() else { return };
    let root = pe::fixture::imports_image(b"api-ms-win-crt-locale-l1-1-0.dll");
    let dir = stage("runtime", &[(&catalog, "apisetschema.dll"), (&catalog, "ntdll.dll")], &[("mines.exe", root)]);
    let request = RuntimeRequest::from_paths(&dir.join("mines.exe"), b"C:\\mines.exe", &dir).unwrap();
    assert_eq!(names(&request), [SCHEMA_MODULE.to_vec(), RUNTIME_MODULE.to_vec()]);
    let _ = std::fs::remove_dir_all(dir);
}
