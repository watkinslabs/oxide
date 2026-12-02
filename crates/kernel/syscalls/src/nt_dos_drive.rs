//! DOS drive namespace derived from the VFS drive root.
//!
//! Each `/windows/<letter>` entry is a DOS drive (`nt_path` maps `X:` onto
//! it); that directory is the only drive registry. The `\??` drive and
//! volume links (listing and open alike, hence the user-mode drive bitmap)
//! and the mount manager's answers are all computed from `drive_roots` on
//! every query, never cached beside it.

extern crate alloc;
use alloc::{string::String, vec::Vec};

/// VFS directory holding one entry per DOS drive letter.
pub const DRIVE_ROOT: &str = "/windows";
/// Object type reported for a drive link.
pub const DRIVE_LINK_TYPE: &str = "SymbolicLink";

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

/// One DOS drive and the VFS directory its root resolves to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DriveRoot { pub index: u8, pub path: String }

/// Resolve every drive-root entry to its directory; `resolve` follows one
/// drive path and answers its directory path, `None` when it is not a
/// directory. Sorted by drive letter, one root per letter. # C: O(drives × lookup)
pub fn drive_roots<I, F>(names: I, mut resolve: F) -> Vec<DriveRoot>
where I: IntoIterator<Item = String>, F: FnMut(&str) -> Option<String> {
    let mut roots: Vec<DriveRoot> = names.into_iter().filter_map(|name| {
        let index = drive_index(&name)?;
        Some(DriveRoot { index, path: resolve(&drive_path(&name))? })
    }).collect();
    roots.sort_by_key(|root| root.index);
    roots.dedup_by_key(|root| root.index);
    roots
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

/// One derived `\??` symbolic link: leaf name and target device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DosLink { pub name: String, pub target: String }

/// Derived `\??` links: per drive, its volume-GUID link then its drive-letter
/// link, both naming the drive's volume device (`mount_mgr` order). # C: O(drives)
pub fn dos_links(roots: &[DriveRoot]) -> Vec<DosLink> {
    crate::nt_mount_mgr::mount_points(roots).into_iter().filter_map(|point| {
        let name = point.link.strip_prefix(crate::nt_mount_mgr::DOS_DEVICES_LINK_PREFIX)
            .or_else(|| point.link.strip_prefix(crate::nt_mount_mgr::NT_LINK_PREFIX))?;
        Some(DosLink { name: name.into(), target: point.device })
    }).collect()
}

/// `\??` children: published objects, then each derived link no published
/// object already names. # C: O(entries × drives)
pub fn with_dos_links(mut entries: Vec<(String, String)>, roots: &[DriveRoot]) -> Vec<(String, String)> {
    for link in dos_links(roots) {
        if entries.iter().any(|(existing, _)| existing.eq_ignore_ascii_case(&link.name)) { continue; }
        entries.push((link.name, DRIVE_LINK_TYPE.into()));
    }
    entries
}

/// Target of the derived link named by object path `path` (a `\??` child,
/// matched without case), `None` when no drive derives it. A published
/// object of the same name is the caller's to prefer, as the listing does.
/// # C: O(drives)
pub fn dos_link_target(path: &str, roots: &[DriveRoot]) -> Option<String> {
    let leaf = path.strip_prefix(sched::nt_object::DOS_DEVICES)?.strip_prefix('\\')?;
    dos_links(roots).into_iter().find(|link| link.name.eq_ignore_ascii_case(leaf)).map(|link| link.target)
}
