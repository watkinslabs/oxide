//! Image-section substitution: which bytes a section over one file lays out.

use super::*;
use alloc::{collections::BTreeMap, vec, vec::Vec};
use pe::builtin::{BUILTIN_MARK, PLACEHOLDER_MARK};

const OPT: usize = 0x98;
const SEC: usize = 0x188;
const DLL_CHARACTERISTICS: usize = OPT + 70;
const RUNTIME_UNIX: &[u8] = b"/usr/local/lib/oxide/windows/x86_64-unix";
const RUNTIME: &[u8] = b"/usr/local/lib/oxide/windows";
const RUNTIME_KERNEL32: &[u8] = b"/usr/local/lib/oxide/windows/x86_64-windows/kernel32.dll";
const SYS_KERNEL32: &[u8] = br"C:\windows\system32\kernel32.dll";
const SYS_KERNEL32_UNIX: &[u8] = b"/windows/c/windows/system32/kernel32.dll";

/// One-section PE32+ image; `tag` marks the bytes so a test can tell files apart.
fn image(mark: &[u8], tag: u8) -> Vec<u8> {
    let mut b = vec![0u8; 0x800]; b[..2].copy_from_slice(b"MZ"); b[0x3c..0x40].copy_from_slice(&(0x80u32).to_le_bytes());
    b[0x40..0x40 + mark.len()].copy_from_slice(mark);
    b[0x80..0x84].copy_from_slice(b"PE\0\0"); b[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes()); b[0x86..0x88].copy_from_slice(&1u16.to_le_bytes()); b[0x94..0x96].copy_from_slice(&240u16.to_le_bytes());
    b[OPT..OPT + 2].copy_from_slice(&0x20bu16.to_le_bytes()); b[OPT + 16..OPT + 20].copy_from_slice(&0x1010u32.to_le_bytes()); b[OPT + 24..OPT + 32].copy_from_slice(&0x1000_0000u64.to_le_bytes()); b[OPT + 32..OPT + 36].copy_from_slice(&0x1000u32.to_le_bytes()); b[OPT + 36..OPT + 40].copy_from_slice(&0x200u32.to_le_bytes()); b[OPT + 56..OPT + 60].copy_from_slice(&0x2000u32.to_le_bytes()); b[OPT + 60..OPT + 64].copy_from_slice(&0x400u32.to_le_bytes()); b[OPT + 108..OPT + 112].copy_from_slice(&16u32.to_le_bytes());
    b[SEC..SEC + 8].copy_from_slice(b".text\0\0\0"); b[SEC + 8..SEC + 12].copy_from_slice(&0x200u32.to_le_bytes()); b[SEC + 12..SEC + 16].copy_from_slice(&0x1000u32.to_le_bytes()); b[SEC + 16..SEC + 20].copy_from_slice(&0x200u32.to_le_bytes()); b[SEC + 20..SEC + 24].copy_from_slice(&0x400u32.to_le_bytes()); b[SEC + 36..SEC + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes());
    b[0x410] = tag; b
}

struct Disk(BTreeMap<Vec<u8>, Vec<u8>>);
impl Disk {
    fn with(entries: &[(&[u8], Vec<u8>)]) -> Self { Self(entries.iter().map(|(path, blob)| (path.to_vec(), blob.clone())).collect()) }
    fn select(&self, file: &[u8], windows: &[u8], unix: &[u8]) -> Result<Selected, u64> { self.select_as(file, windows, unix, None) }
    fn select_as(&self, file: &[u8], windows: &[u8], unix: &[u8], order: Option<LoadOrder>) -> Result<Selected, u64> {
        select(file, Some(windows), unix, Some(&runtime_dll_dir(RUNTIME_UNIX)), order, |path| self.0.get(path).cloned().map(|blob| (blob, ())))
    }
}

fn runtime(tag: u8) -> Vec<u8> { image(BUILTIN_MARK, tag) }

#[test]
fn the_runtime_directory_is_the_parent_of_the_handoff_unix_module_directory() {
    assert_eq!(runtime_dll_dir(RUNTIME_UNIX), RUNTIME);
    assert_eq!(runtime_dll_dir(b"/usr/local/lib/oxide/windows/x86_64-unix/"), RUNTIME);
    assert_eq!(runtime_dll_dir(b"/opt/wine"), b"/opt/wine");
    let [first, second] = builtin_candidates(RUNTIME, b"kernel32.dll");
    assert_eq!(first, RUNTIME_KERNEL32);
    assert_eq!(second, b"/usr/local/lib/oxide/windows/kernel32.dll");
}

#[test]
fn only_a_file_directly_in_the_system_directory_is_in_it() {
    assert!(in_system_directory(SYS_KERNEL32));
    assert!(in_system_directory(br"c:\WINDOWS\System32\x.dll"));
    assert!(!in_system_directory(br"C:\windows\system32\drivers\x.sys"));
    assert!(!in_system_directory(br"C:\windows\system32\"));
    assert!(!in_system_directory(br"C:\Program Files\app\x.dll"));
}

#[test]
fn an_unconfigured_module_takes_the_default_in_the_system_directory_or_when_marked() {
    use pe::builtin::Mark;
    assert_eq!(unconfigured(Mark::Placeholder, false), LoadOrder::Default);
    assert_eq!(unconfigured(Mark::Builtin, false), LoadOrder::Default);
    assert_eq!(unconfigured(Mark::Native, true), LoadOrder::Default);
    assert_eq!(unconfigured(Mark::Native, false), LoadOrder::NativeBuiltin);
}

const SYS_D3D11: &[u8] = br"C:\windows\system32\d3d11.dll";
const SYS_D3D11_UNIX: &[u8] = b"/windows/c/windows/system32/d3d11.dll";
const RUNTIME_D3D11: &[u8] = b"/usr/local/lib/oxide/windows/x86_64-windows/d3d11.dll";

/// DXVK's d3d11.dll in the system folder is what a process maps when its
/// overrides say native; without them Wine's builtin is.
#[test]
fn a_native_override_maps_the_system_folder_file_and_the_default_maps_the_builtin() {
    let disk = Disk::with(&[(RUNTIME_D3D11, runtime(0xb1))]);
    let dxvk = image(b"", 0xd1);
    assert_eq!(disk.select(&dxvk, SYS_D3D11, SYS_D3D11_UNIX), Ok(Selected::Runtime(runtime(0xb1), ())));
    for native in [LoadOrder::Native, LoadOrder::NativeBuiltin] {
        assert_eq!(disk.select_as(&dxvk, SYS_D3D11, SYS_D3D11_UNIX, Some(native)), Ok(Selected::File));
    }
    assert_eq!(disk.select_as(&dxvk, SYS_D3D11, SYS_D3D11_UNIX, Some(LoadOrder::BuiltinNative)), Ok(Selected::Runtime(runtime(0xb1), ())));
    assert_eq!(disk.select_as(&dxvk, SYS_D3D11, SYS_D3D11_UNIX, Some(LoadOrder::Disabled)), Err(STATUS_DLL_NOT_FOUND));
}

/// A runtime-marked or placeholder file asked for native has no native
/// image: the module is not found.
#[test]
fn a_marked_file_asked_for_native_is_not_found() {
    let disk = Disk::with(&[(RUNTIME_KERNEL32, runtime(0xa9))]);
    for marked in [runtime(0x01), image(PLACEHOLDER_MARK, 0)] {
        assert_eq!(disk.select_as(&marked, SYS_KERNEL32, SYS_KERNEL32_UNIX, Some(LoadOrder::Native)), Err(STATUS_DLL_NOT_FOUND));
        assert_eq!(disk.select_as(&marked, SYS_KERNEL32, SYS_KERNEL32_UNIX, Some(LoadOrder::NativeBuiltin)), Ok(Selected::Runtime(runtime(0xa9), ())));
    }
    assert_eq!(disk.select_as(&image(PLACEHOLDER_MARK, 0), SYS_KERNEL32, SYS_KERNEL32_UNIX, Some(LoadOrder::NativeBuiltin)), Ok(Selected::Runtime(runtime(0xa9), ())));
}

#[test]
fn a_placeholder_in_the_system_directory_lays_out_the_runtime_module() {
    let disk = Disk::with(&[(RUNTIME_KERNEL32, runtime(0xa1))]);
    let placeholder = image(PLACEHOLDER_MARK, 0x00);
    assert_eq!(disk.select(&placeholder, SYS_KERNEL32, SYS_KERNEL32_UNIX), Ok(Selected::Runtime(runtime(0xa1), ())));
}

#[test]
fn a_runtime_copy_in_the_system_directory_lays_out_the_current_runtime_module() {
    // An older copy left by setup still loads the module the runtime ships.
    let disk = Disk::with(&[(RUNTIME_KERNEL32, runtime(0xa2))]);
    assert_eq!(disk.select(&runtime(0x01), SYS_KERNEL32, SYS_KERNEL32_UNIX), Ok(Selected::Runtime(runtime(0xa2), ())));
}

#[test]
fn a_placeholder_without_a_runtime_module_fails_and_a_runtime_copy_falls_back_to_itself() {
    let disk = Disk::with(&[]);
    assert_eq!(disk.select(&image(PLACEHOLDER_MARK, 0), SYS_KERNEL32, SYS_KERNEL32_UNIX), Err(STATUS_DLL_NOT_FOUND));
    assert_eq!(disk.select(&runtime(0x01), SYS_KERNEL32, SYS_KERNEL32_UNIX), Ok(Selected::File));
    // No runtime launch, no runtime directory.
    assert_eq!(select(&image(PLACEHOLDER_MARK, 0), Some(SYS_KERNEL32), SYS_KERNEL32_UNIX, None, None, |_| None::<(Vec<u8>, ())>), Err(STATUS_DLL_NOT_FOUND));
}

#[test]
fn an_unmarked_candidate_is_not_a_runtime_module() {
    let disk = Disk::with(&[(RUNTIME_KERNEL32, image(b"", 0xa3)), (b"/usr/local/lib/oxide/windows/kernel32.dll", runtime(0xa4))]);
    assert_eq!(disk.select(&image(PLACEHOLDER_MARK, 0), SYS_KERNEL32, SYS_KERNEL32_UNIX), Ok(Selected::Runtime(runtime(0xa4), ())));
    let disk = Disk::with(&[(RUNTIME_KERNEL32, image(b"", 0xa3))]);
    assert_eq!(disk.select(&image(PLACEHOLDER_MARK, 0), SYS_KERNEL32, SYS_KERNEL32_UNIX), Err(STATUS_DLL_NOT_FOUND));
    // A marked candidate that is no loadable image reports the format, not absence.
    let mut broken = runtime(0xa5); broken[0x84] = 0x4c;
    let disk = Disk::with(&[(RUNTIME_KERNEL32, broken)]);
    assert_eq!(disk.select(&image(PLACEHOLDER_MARK, 0), SYS_KERNEL32, SYS_KERNEL32_UNIX), Err(STATUS_NOT_SUPPORTED));
}

#[test]
fn a_real_module_outside_the_runtime_set_in_the_system_directory_is_laid_out_as_is() {
    let disk = Disk::with(&[(RUNTIME_KERNEL32, runtime(0xa6))]);
    assert_eq!(disk.select(&image(b"", 0x55), br"C:\windows\system32\vendor.dll", b"/windows/c/windows/system32/vendor.dll"), Ok(Selected::File));
}

#[test]
fn a_real_module_shadowing_a_runtime_name_follows_the_default_order() {
    let disk = Disk::with(&[(RUNTIME_KERNEL32, runtime(0xa7))]);
    assert_eq!(disk.select(&image(b"", 0x55), SYS_KERNEL32, SYS_KERNEL32_UNIX), Ok(Selected::Runtime(runtime(0xa7), ())));
    // A runtime module that prefers native yields to the file.
    let mut prefers = runtime(0xa8); prefers[DLL_CHARACTERISTICS] = pe::builtin::DLLCHARACTERISTICS_PREFER_NATIVE as u8;
    let disk = Disk::with(&[(RUNTIME_KERNEL32, prefers)]);
    assert_eq!(disk.select(&image(b"", 0x55), SYS_KERNEL32, SYS_KERNEL32_UNIX), Ok(Selected::File));
    // Outside the system directory the file is laid out without a lookup.
    assert_eq!(select(&image(b"", 0x55), Some(br"C:\app\kernel32.dll"), b"/windows/c/app/kernel32.dll", Some(RUNTIME), None, |_| -> Option<(Vec<u8>, ())> { panic!("no lookup") }), Ok(Selected::File));
}

#[test]
fn the_runtime_module_itself_is_laid_out_without_a_second_read() {
    let own = runtime(0xa9);
    assert_eq!(select(&own, Some(br"Z:\usr\local\lib\oxide\windows\x86_64-windows\kernel32.dll"), RUNTIME_KERNEL32, Some(RUNTIME), None, |_| -> Option<(Vec<u8>, ())> { panic!("no reread") }), Ok(Selected::File));
}
