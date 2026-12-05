//! Which bytes an image section over one file lays out (`31p§3`): the file, or
//! the runtime module of the same name from the runtime module directory, by
//! the module's load order (`nt_load_order`). The VFS and registry reads stay
//! in the gated section glue; every decision lives here.
use alloc::vec::Vec;
use pe::builtin::{Mark, DLLCHARACTERISTICS_PREFER_NATIVE};
pub use pe::builtin::runtime_dll_dir;

pub const STATUS_DLL_NOT_FOUND: u64 = 0xc000_0135;
pub const STATUS_NOT_SUPPORTED: u64 = 0xc000_00bb;
/// Native system directory, trailing separator included; compared caselessly.
const SYSTEM_DIRECTORY_PREFIX: &[u8] = b"C:\\windows\\system32\\";
/// Runtime PE module subdirectory beside it.
const PE_MODULE_SUBDIR: &[u8] = b"/x86_64-windows";

use crate::nt_load_order::LoadOrder;

/// Outcome for one image section: the file itself, or a runtime module's
/// bytes with the handle `read` returned them through.
#[derive(Debug, Eq, PartialEq)]
pub enum Selected<T = ()> { File, Runtime(Vec<u8>, T) }

/// A DOS path names a file directly inside the system directory. # C: O(path)
pub fn in_system_directory(windows_path: &[u8]) -> bool {
    let len = SYSTEM_DIRECTORY_PREFIX.len();
    windows_path.len() > len && windows_path[..len].eq_ignore_ascii_case(SYSTEM_DIRECTORY_PREFIX)
        && !windows_path[len..].contains(&b'\\')
}

/// Ordered paths a runtime module of one lookup name is read from. # C: O(path)
pub fn builtin_candidates(dll_dir: &[u8], name: &[u8]) -> [Vec<u8>; 2] {
    let join = |sub: &[u8]| { let mut path = dll_dir.to_vec(); path.extend_from_slice(sub); path.push(b'/'); path.extend_from_slice(name); path };
    [join(PE_MODULE_SUBDIR), join(b"")]
}

/// Choose the bytes an image section over `file` lays out. `windows_path` is
/// the file's DOS spelling, `unix_path` its VFS path, `dll_dir` the runtime
/// directory (none outside the NT personality), `configured` the module's
/// configured order and `main_image` whether `file` is a new process's main
/// image (both for `nt_load_order`), `read` one VFS read. Disabled, or a
/// runtime-marked or placeholder file asked for native, is
/// `STATUS_DLL_NOT_FOUND`; a placeholder is the runtime module or nothing; a
/// runtime-marked file is the runtime module, else itself; otherwise native
/// orders take the file, builtin orders the runtime module (with the default
/// order yielding to one that prefers native) and fall back to the file
/// unless builtin-only. Only a runtime-marked, parseable candidate is a
/// runtime module. # C: O(candidate bytes)
pub fn select<T, F: FnMut(&[u8]) -> Option<(Vec<u8>, T)>>(file: &[u8], windows_path: Option<&[u8]>, unix_path: &[u8],
    dll_dir: Option<&[u8]>, configured: Option<LoadOrder>, main_image: bool, mut read: F) -> Result<Selected<T>, u64> {
    let mark = pe::builtin::mark(file);
    let mut order = configured.unwrap_or_else(|| crate::nt_load_order::unconfigured(mark,
        windows_path.is_some_and(in_system_directory), main_image, || version_company(file)));
    if order == LoadOrder::Disabled { return Err(STATUS_DLL_NOT_FOUND); }
    match mark {
        Mark::Builtin if order == LoadOrder::Native => return Err(STATUS_DLL_NOT_FOUND),
        Mark::Builtin => order = LoadOrder::BuiltinNative,
        Mark::Placeholder if order == LoadOrder::Native => return Err(STATUS_DLL_NOT_FOUND),
        Mark::Placeholder => order = LoadOrder::Builtin,
        Mark::Native => {}
    }
    if matches!(order, LoadOrder::Native | LoadOrder::NativeBuiltin) { return Ok(Selected::File); }
    let mut status = STATUS_DLL_NOT_FOUND;
    let found = (|| {
        let name = pe::builtin::lookup_name(file, unix_path)?;
        for candidate in builtin_candidates(dll_dir?, &name) {
            if candidate.as_slice() == unix_path { return None; }
            let Some((blob, handle)) = read(&candidate) else { continue };
            if pe::builtin::mark(&blob) != Mark::Builtin { continue; }
            let characteristics = match pe::parse(&blob).and_then(|image| pe::image_information(&image, blob.len() as u64)) {
                Ok(info) => info.dll_characteristics,
                Err(_) => { status = STATUS_NOT_SUPPORTED; continue }
            };
            return Some((blob, handle, characteristics));
        }
        None
    })();
    match (order, found) {
        (LoadOrder::Default, Some((_, _, characteristics))) if characteristics & DLLCHARACTERISTICS_PREFER_NATIVE != 0 => Ok(Selected::File),
        (_, Some((blob, handle, _))) => Ok(Selected::Runtime(blob, handle)),
        (LoadOrder::Builtin, None) => Err(status),
        (_, None) => Ok(Selected::File),
    }
}

/// The vendor `file`'s version resource names. # C: O(headers + resource)
fn version_company(file: &[u8]) -> pe::version_res::Company {
    pe::parse(file).and_then(|image| pe::server_image::server_image(&image, file.len() as u64))
        .map_or(pe::version_res::Company::Unknown, |image| pe::version_res::company(&image.version))
}

#[cfg(test)] #[path = "tests/nt_builtin_image.rs"] mod tests;
