//! Runtime-module marks carried in a PE file's DOS stub (`31p§3`).
//!
//! A runtime module is linked with a fixed string in the 32 bytes after the
//! DOS header; a placeholder written by system setup carries a second one.
//! The mark decides whether a mapped file is itself the module or stands in
//! for the runtime module of the same name.
use alloc::vec::Vec;

/// DOS header length; the mark starts immediately after it.
const DOS_HEADER_BYTES: usize = 64;
/// Stub window compared against each mark, the bytes after the DOS header.
const MARK_WINDOW_BYTES: usize = 32;
/// Mark of a runtime module, terminating NUL included.
pub const BUILTIN_MARK: &[u8] = b"Wine builtin DLL\0";
/// Mark of a setup-written placeholder, terminating NUL included.
pub const PLACEHOLDER_MARK: &[u8] = b"Wine placeholder DLL\0";
/// Runtime-module characteristic: an existing non-runtime file of this name wins.
pub const DLLCHARACTERISTICS_PREFER_NATIVE: u16 = 0x0010;
/// Runtime Unix module subdirectory the exec handoff names (`31y`).
const UNIX_MODULE_SUBDIR: &[u8] = b"/x86_64-unix";

/// Runtime module directory, the parent of the PE module subdirectory,
/// derived from the runtime Unix module directory: its parent when it names
/// the Unix module subdirectory, else itself. The kernel's substitution
/// (`31p§3`) and the launcher's `WINEDLLDIR0` (`31ab§3`) both use it.
/// # C: O(path)
pub fn runtime_dll_dir(unix_module_dir: &[u8]) -> Vec<u8> {
    let dir = unix_module_dir.strip_suffix(b"/").unwrap_or(unix_module_dir);
    dir.strip_suffix(UNIX_MODULE_SUBDIR).unwrap_or(dir).to_vec()
}

/// What a PE file is, by the mark in its DOS stub.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum Mark { Native, Builtin, Placeholder }

/// Classify one file by its DOS stub. A file shorter than the DOS header plus
/// the mark window, or without the DOS magic, carries no mark. # C: O(1)
pub fn mark(raw: &[u8]) -> Mark {
    if raw.len() < DOS_HEADER_BYTES + MARK_WINDOW_BYTES || &raw[..2] != b"MZ" { return Mark::Native; }
    let window = &raw[DOS_HEADER_BYTES..DOS_HEADER_BYTES + MARK_WINDOW_BYTES];
    if window.starts_with(BUILTIN_MARK) { Mark::Builtin }
    else if window.starts_with(PLACEHOLDER_MARK) { Mark::Placeholder }
    else { Mark::Native }
}

/// Name the runtime module standing behind one file is looked up by: for a
/// marked file the export directory's module name when it has one, otherwise
/// the file's own base name; ASCII-lowercased. A non-ASCII name names no
/// runtime module. # C: O(name length)
pub fn lookup_name(raw: &[u8], file_name: &[u8]) -> Option<Vec<u8>> {
    let marked = mark(raw) != Mark::Native;
    let exported = marked.then(|| crate::parse(raw).ok()).flatten().and_then(|image| image.exports().ok().flatten()).map(|exports| exports.name)
        .filter(|name| !name.is_empty());
    let name = match exported {
        Some(name) => name,
        None => file_name.rsplit(|byte| *byte == b'\\' || *byte == b'/').next().unwrap_or(file_name),
    };
    if name.is_empty() || !name.is_ascii() { return None; }
    Some(name.to_ascii_lowercase())
}
