//! Which bytes an image section over one file lays out (`31p§3`): the file, or
//! the runtime module of the same name from the runtime module directory. The
//! VFS reads stay in the gated section glue; every decision lives here.
use alloc::vec::Vec;
use pe::builtin::{Mark, DLLCHARACTERISTICS_PREFER_NATIVE};

pub const STATUS_DLL_NOT_FOUND: u64 = 0xc000_0135;
pub const STATUS_NOT_SUPPORTED: u64 = 0xc000_00bb;
/// Native system directory, trailing separator included; compared caselessly.
const SYSTEM_DIRECTORY_PREFIX: &[u8] = b"C:\\windows\\system32\\";
/// Runtime Unix module subdirectory the exec handoff names (`31y`).
const UNIX_MODULE_SUBDIR: &[u8] = b"/x86_64-unix";
/// Runtime PE module subdirectory beside it.
const PE_MODULE_SUBDIR: &[u8] = b"/x86_64-windows";

/// Load order a file's mark and location select.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum LoadOrder {
    /// Placeholder: the runtime module or nothing.
    Builtin,
    /// Runtime-marked file: the runtime module, else the file itself.
    BuiltinThenFile,
    /// Unmarked file in the system directory: the runtime module unless it
    /// prefers native, else the file.
    Default,
    /// Unmarked file elsewhere: the file.
    File,
}

/// Outcome for one image section.
#[derive(Debug, Eq, PartialEq)]
pub enum Selected { File, Runtime(Vec<u8>) }

/// # C: O(1)
pub const fn load_order(mark: Mark, system_directory: bool) -> LoadOrder {
    match mark {
        Mark::Placeholder => LoadOrder::Builtin,
        Mark::Builtin => LoadOrder::BuiltinThenFile,
        Mark::Native if system_directory => LoadOrder::Default,
        Mark::Native => LoadOrder::File,
    }
}

/// A DOS path names a file directly inside the system directory. # C: O(path)
pub fn in_system_directory(windows_path: &[u8]) -> bool {
    let len = SYSTEM_DIRECTORY_PREFIX.len();
    windows_path.len() > len && windows_path[..len].eq_ignore_ascii_case(SYSTEM_DIRECTORY_PREFIX)
        && !windows_path[len..].contains(&b'\\')
}

/// Runtime directory holding the PE module subdirectory, derived from the
/// runtime Unix module directory: its parent when it names the Unix module
/// subdirectory, else itself. # C: O(path)
pub fn runtime_dll_dir(unix_module_dir: &[u8]) -> Vec<u8> {
    let dir = unix_module_dir.strip_suffix(b"/").unwrap_or(unix_module_dir);
    dir.strip_suffix(UNIX_MODULE_SUBDIR).unwrap_or(dir).to_vec()
}

/// Ordered paths a runtime module of one lookup name is read from. # C: O(path)
pub fn builtin_candidates(dll_dir: &[u8], name: &[u8]) -> [Vec<u8>; 2] {
    let join = |sub: &[u8]| { let mut path = dll_dir.to_vec(); path.extend_from_slice(sub); path.push(b'/'); path.extend_from_slice(name); path };
    [join(PE_MODULE_SUBDIR), join(b"")]
}

/// Choose the bytes an image section over `file` lays out. `windows_path` is
/// the file's DOS spelling, `unix_path` its VFS path, `dll_dir` the runtime
/// directory (none outside a runtime launch), `read` one VFS read. Only a
/// runtime-marked, parseable candidate is a runtime module; others are
/// skipped. # C: O(candidate bytes)
pub fn select<F: FnMut(&[u8]) -> Option<Vec<u8>>>(file: &[u8], windows_path: Option<&[u8]>, unix_path: &[u8],
    dll_dir: Option<&[u8]>, mut read: F) -> Result<Selected, u64> {
    let order = load_order(pe::builtin::mark(file), windows_path.is_some_and(in_system_directory));
    if order == LoadOrder::File { return Ok(Selected::File); }
    let mut status = STATUS_DLL_NOT_FOUND;
    let found = (|| {
        let name = pe::builtin::lookup_name(file, unix_path)?;
        for candidate in builtin_candidates(dll_dir?, &name) {
            if candidate.as_slice() == unix_path { return None; }
            let Some(blob) = read(&candidate) else { continue };
            if pe::builtin::mark(&blob) != Mark::Builtin { continue; }
            let characteristics = match pe::parse(&blob).and_then(|image| pe::image_information(&image, blob.len() as u64)) {
                Ok(info) => info.dll_characteristics,
                Err(_) => { status = STATUS_NOT_SUPPORTED; continue }
            };
            return Some((blob, characteristics));
        }
        None
    })();
    match (order, found) {
        (LoadOrder::Default, Some((_, characteristics))) if characteristics & DLLCHARACTERISTICS_PREFER_NATIVE != 0 => Ok(Selected::File),
        (_, Some((blob, _))) => Ok(Selected::Runtime(blob)),
        (LoadOrder::Builtin, None) => Err(status),
        (_, None) => Ok(Selected::File),
    }
}

#[cfg(test)] #[path = "tests/nt_builtin_image.rs"] mod tests;
