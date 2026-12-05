//! NT names of an open file, derived from its VFS path through the DOS
//! drive namespace (`nt_dos_drive`). The VFS path is the only source: the
//! object name, the volume-relative file name and the Unix name all render
//! from it on every query, never from text retained at open.
//!
//! | query | answer |
//! |---|---|
//! | object name | `\??\X:\rest` under the deepest drive root; `\??\unix/path` outside every root |
//! | file name | object name after its first two components (`\rest`) |
//! | Unix name | the VFS path, unchanged |
//! | initial directory | DOS spelling of a Unix task's working directory (`initial_directory`) |

extern crate alloc;
use alloc::{string::String, vec::Vec};
use crate::nt_dos_drive::DriveRoot;

/// Object-name prefix of a path outside every drive root; the Unix path follows verbatim.
pub const UNIX_PREFIX: &str = "\\??\\unix";
const DOS_DEVICES_PREFIX: &str = "\\??\\";
/// DOS spelling of the `\??\unix` device (`\??\` respelled `\\?\`).
#[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
const UNIX_DOS_PREFIX: &str = "\\\\?\\unix";

/// Rest of `path` below directory `root`, `None` when `root` is not one of
/// its ancestors (or itself). # C: O(path)
fn below<'a>(path: &'a str, root: &str) -> Option<&'a str> {
    if root == "/" { return path.strip_prefix('/'); }
    let rest = path.strip_prefix(root)?;
    if rest.is_empty() { return Some(rest); }
    rest.strip_prefix('/')
}

/// NT object name of the file at absolute VFS `path`. The deepest drive root
/// that is an ancestor names the volume, the lowest letter among drives
/// sharing that root; a path below no drive root keeps its Unix spelling
/// under `\??\unix`. # C: O(drives × path)
pub fn object_name(path: &str, roots: &[DriveRoot]) -> String {
    let mut best: Option<(&DriveRoot, &str)> = None;
    for root in roots {
        let Some(rest) = below(path, &root.path) else { continue; };
        if best.is_none_or(|(chosen, _)| root.path.len() > chosen.path.len()) { best = Some((root, rest)); }
    }
    let Some((root, rest)) = best else {
        let mut name = String::from(UNIX_PREFIX);
        name.push_str(path);
        return name;
    };
    let mut name = String::from(DOS_DEVICES_PREFIX);
    name.push_str(&crate::nt_dos_drive::drive_link_name(root.index));
    name.push('\\');
    for (index, part) in rest.split('/').filter(|part| !part.is_empty()).enumerate() {
        if index != 0 { name.push('\\'); }
        name.push_str(part);
    }
    name
}

/// DOS-spelled directory an NT process started from a Unix task begins in:
/// the task's working directory `cwd` through the deepest drive root
/// (`X:\rest\`), a directory outside every drive as `\\?\unix\rest\`,
/// and `fallback` (the Windows directory) for a task with no reachable
/// directory. Always ends in a separator. # C: O(drives × path)
#[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
pub fn initial_directory(cwd: Option<&str>, roots: &[DriveRoot], fallback: &str) -> String {
    let Some(cwd) = cwd.filter(|path| path.starts_with('/')) else { return String::from(fallback); };
    let name = object_name(cwd, roots);
    let mut dos = match name.strip_prefix(UNIX_PREFIX) {
        Some(unix) => { let mut dos = String::from(UNIX_DOS_PREFIX); dos.push_str(&unix.replace('/', "\\")); dos }
        None => String::from(&name[DOS_DEVICES_PREFIX.len()..]),
    };
    if !dos.ends_with('\\') { dos.push('\\'); }
    dos
}

/// File name of a file-information reply: the object name with its volume
/// (first two components) removed, so `\??\C:\a\b` answers `\a\b`.
/// # C: O(name)
pub fn volume_relative(object_name: &str) -> &str {
    let bytes = object_name.as_bytes();
    let mut index = 0;
    for _ in 0..2 {
        while index < bytes.len() && bytes[index] == b'\\' { index += 1; }
        while index < bytes.len() && bytes[index] != b'\\' { index += 1; }
    }
    &object_name[index..]
}

/// Outcome of a reply whose variable name follows a fixed header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NameFit {
    /// Buffer below the class's minimum size.
    LengthMismatch,
    /// Header fits; `copied` name bytes of the full name fit after it.
    Overflow { copied: usize },
    /// Whole name fits.
    Complete,
}

/// Fit a `name_bytes`-long name after a `header`-byte record into a
/// `length`-byte buffer whose class minimum is `minimum`. A name longer than
/// the room left is truncated to that many bytes and reported as overflow.
/// # C: O(1)
pub fn fit_name(length: usize, minimum: usize, header: usize, name_bytes: usize) -> NameFit {
    if length < minimum { return NameFit::LengthMismatch; }
    let room = length.saturating_sub(header);
    if room < name_bytes { return NameFit::Overflow { copied: room }; }
    NameFit::Complete
}

/// Information class answering a file's Unix name (`ULONG Length; char Name[]`).
pub const UNIX_NAME_INFORMATION: u32 = 1000;
const UNIX_NAME_HEADER: usize = 4;

/// Unix-name record for a `length`-byte buffer: the whole record, or only
/// the length field when the name does not fit (`Overflow`), so a caller can
/// size its buffer from it. # C: O(name)
pub fn unix_name_record(name: &str, length: usize) -> (NameFit, Vec<u8>) {
    let fit = fit_name(length, UNIX_NAME_HEADER, UNIX_NAME_HEADER, name.len());
    let mut record = Vec::new();
    if fit == NameFit::LengthMismatch { return (fit, record); }
    record.extend_from_slice(&(name.len() as u32).to_ne_bytes());
    if fit == NameFit::Complete { record.extend_from_slice(name.as_bytes()); }
    (fit, record)
}
