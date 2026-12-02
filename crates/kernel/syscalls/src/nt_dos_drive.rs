//! DOS drive namespace derived from the VFS drive root.
//!
//! Each `/windows/<letter>` entry is a DOS drive (`nt_path` maps `X:` onto
//! it); that directory is the only drive registry. The drive bitmap and the
//! `\??` object-directory drive links are computed from it on every query,
//! never cached beside it.

extern crate alloc;
use alloc::{string::String, vec::Vec};

/// VFS directory holding one entry per DOS drive letter.
pub const DRIVE_ROOT: &str = "/windows";
/// Object type reported for a drive link.
pub const DRIVE_LINK_TYPE: &str = "SymbolicLink";
const DRIVE_LETTERS: u8 = 26;

/// Zero-based drive number (`A` = 0) named by one drive-root entry. # C: O(1)
pub fn drive_index(name: &str) -> Option<u8> {
    let bytes = name.as_bytes();
    (bytes.len() == 1 && bytes[0].is_ascii_alphabetic()).then(|| bytes[0].to_ascii_uppercase() - b'A')
}

/// VFS path of one drive-root entry. # C: O(1)
pub fn drive_path(name: &str) -> String {
    let mut path = String::from(DRIVE_ROOT);
    path.push('/');
    path.push_str(name);
    path
}

struct DriveNames { names: Vec<String> }

impl vfs::DirEmit for DriveNames {
    fn emit(&mut self, name: &str, _ino: u64, _kind: vfs::FileType, _next: u64) -> bool {
        if drive_index(name).is_some() { self.names.push(name.into()); }
        true
    }
}

/// Entries of the drive-root directory that name a drive letter, in stored
/// spelling. # C: O(directory entries)
pub fn drive_root_names(dir: &vfs::Inode) -> Vec<String> {
    let mut actor = DriveNames { names: Vec::new() };
    let mut ctx = vfs::DirContext::new(0, &mut actor);
    let _ = dir.readdir(&mut ctx);
    actor.names
}

/// Bitmap (`A` = bit 0) of the drives whose root resolves to a directory.
/// `is_directory` resolves one drive path, following its link. # C: O(drives × lookup)
pub fn drive_mask<I, F>(names: I, mut is_directory: F) -> u32
where I: IntoIterator<Item = String>, F: FnMut(&str) -> bool {
    let mut mask = 0u32;
    for name in names {
        let Some(index) = drive_index(&name) else { continue; };
        if is_directory(&drive_path(&name)) { mask |= 1 << index; }
    }
    mask
}

/// Object-directory name of drive `index` (`2` → `C:`). # C: O(1)
pub fn drive_link_name(index: u8) -> String {
    let mut name = String::new();
    name.push((b'A' + index) as char);
    name.push(':');
    name
}

/// Whether an object-directory path names the DOS device directory. # C: O(1)
pub fn is_dos_devices_directory(path: &str) -> bool { path == sched::nt_object::DOS_DEVICES }

/// `\??` children: published objects, then one drive link per drive in
/// `mask` that no published object already names. # C: O(entries × drives)
pub fn with_drive_links(mut entries: Vec<(String, String)>, mask: u32) -> Vec<(String, String)> {
    for index in 0..DRIVE_LETTERS {
        if mask & (1 << index) == 0 { continue; }
        let name = drive_link_name(index);
        if entries.iter().any(|(existing, _)| existing.eq_ignore_ascii_case(&name)) { continue; }
        entries.push((name, DRIVE_LINK_TYPE.into()));
    }
    entries
}
