//! DOS drive namespace derived from the VFS drive root.
//!
//! Each `/windows/<letter>` entry is a DOS drive (`nt_path` maps `X:` onto
//! it); that directory is the only drive registry. The mount manager's
//! answers are computed from `drive_roots` on every query. Its `\??` drive
//! and volume links are permanent symbolic-link objects it publishes when a
//! drive appears (`LinkLedger`): a caller may remove one
//! (`DefineDosDevice(DDD_REMOVE_DEFINITION)`), and it stays removed until
//! the drive is removed and appears again, as the mount manager's links do.

extern crate alloc;
use alloc::{format, string::String, vec::Vec};

/// VFS directory holding one entry per DOS drive letter.
pub const DRIVE_ROOT: &str = "/windows";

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

/// The links the mount manager has published, by name, for drives still
/// present.
#[derive(Debug, Default)]
pub struct LinkLedger { names: Vec<String> }

/// One reconciliation: links to publish now, published names to retire.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Reconciled { pub publish: Vec<DosLink>, pub retire: Vec<String> }

impl LinkLedger {
    /// An empty ledger. # C: O(1)
    pub const fn new() -> Self { Self { names: Vec::new() } }

    /// Reconcile with the links the present drives derive: a link never
    /// published is published once; a published name whose drive is gone is
    /// retired; a published link a caller removed is not published again.
    /// # C: O(links × published)
    pub fn reconcile(&mut self, links: &[DosLink]) -> Reconciled {
        let mut out = Reconciled::default();
        self.names.retain(|name| {
            let present = links.iter().any(|link| link.name.eq_ignore_ascii_case(name));
            if !present { out.retire.push(name.clone()); }
            present
        });
        for link in links {
            if self.names.iter().any(|name| name.eq_ignore_ascii_case(&link.name)) { continue; }
            self.names.push(link.name.clone());
            out.publish.push(link.clone());
        }
        out
    }
}

/// Drive holding the file at absolute VFS `path` on device `file_dev`.
/// Walking up from `path`, the first directory that is a drive root names
/// it, the lowest letter among drives sharing that root; the walk stops at
/// the first directory on another device, so no volume is crossed.
/// `directory_device(dir)` answers a directory's device, `None` for a
/// non-directory or a failed lookup (skipped). # C: O(depth × (drives + lookup))
pub fn dos_device<D>(path: &str, file_dev: u64, roots: &[DriveRoot], mut directory_device: D) -> Option<u8>
where D: FnMut(&str) -> Option<u64> {
    let mut dir = path.trim_end_matches('/');
    if dir.is_empty() { dir = "/"; }
    loop {
        if let Some(dev) = directory_device(dir) {
            if dev != file_dev { return None; }
            if let Some(root) = roots.iter().find(|root| root.path == dir) { return Some(root.index); }
        }
        dir = match dir.rfind('/') { Some(0) if dir.len() > 1 => "/", Some(at) if at > 0 => &dir[..at], _ => return None };
    }
}

/// Object-name prefixes that can reach a volume device: the volume device
/// names and the volume-GUID links.
const VOLUME_NAME_PREFIXES: [&str; 4] = ["\\Device\\HarddiskVolume", "\\Device\\Floppy", "\\??\\Volume{", "\\DosDevices\\Volume{"];
const PHYSICAL_DRIVE_NAMES: [&str; 2] = ["\\??\\PhysicalDrive0", "\\DosDevices\\PhysicalDrive0"];
const DOS_DRIVE_PREFIXES: [&str; 2] = ["\\??\\", "\\DosDevices\\"];

/// `raw` after `prefix`, matched without ASCII case. # C: O(prefix)
fn strip_prefix_ignore_case<'a>(raw: &'a str, prefix: &str) -> Option<&'a str> {
    raw.get(..prefix.len()).filter(|head| head.eq_ignore_ascii_case(prefix)).map(|_| &raw[prefix.len()..])
}

/// Whether object name `raw` may reach a volume device, so the drive scan
/// behind `volume_drive_path` is worth running. # C: O(1)
pub fn names_volume_device(raw: &str) -> bool {
    VOLUME_NAME_PREFIXES.iter().any(|prefix| strip_prefix_ignore_case(raw, prefix).is_some())
        || strip_prefix_ignore_case(raw, r"\\.\Volume{").is_some()
}

/// Volume index named by a bare volume-device or volume-GUID link. # C: O(drives)
pub fn volume_device_index(raw: &str, roots: &[DriveRoot]) -> Option<u8> {
    crate::nt_mount_mgr::volumes(roots).into_iter().find_map(|volume| {
        let guid = volume.guid_link.strip_prefix(crate::nt_mount_mgr::NT_LINK_PREFIX).unwrap_or(&volume.guid_link);
        let dos_guid = format!("{}{}", crate::nt_mount_mgr::DOS_DEVICES_LINK_PREFIX, guid);
        let win32_guid = format!(r"\\.\{guid}");
        let names = [volume.device, volume.guid_link, dos_guid, win32_guid];
        names.iter().any(|name| raw.eq_ignore_ascii_case(name)).then_some(volume.index)
    })
}

/// Whether `raw` names the first physical disk in the DOS device namespace. # C: O(1)
pub fn names_physical_drive(raw: &str) -> bool {
    PHYSICAL_DRIVE_NAMES.iter().any(|name| raw.eq_ignore_ascii_case(name))
}

/// DOS namespace drive root index (`C:` → 2), excluding paths below it. # C: O(1)
pub fn drive_device_index(raw: &str) -> Option<u8> {
    DOS_DRIVE_PREFIXES.iter().find_map(|prefix| {
        let name = strip_prefix_ignore_case(raw, prefix)?;
        let bytes = name.as_bytes();
        (bytes.len() == 2 && bytes[1] == b':' && bytes[0].is_ascii_alphabetic()).then_some(bytes[0].to_ascii_uppercase() - b'A')
    })
}

/// Drive spelling (`\??\X:\rest`) of an object name that continues below a
/// drive's volume device, reached by its device name or a volume-GUID link
/// (matched without case): the volume's file system parses the rest from
/// the drive root. `None` when `raw` names no volume or the device itself.
/// # C: O(drives × name)
pub fn volume_drive_path(raw: &str, roots: &[DriveRoot]) -> Option<String> {
    for volume in crate::nt_mount_mgr::volumes(roots) {
        let guid = volume.guid_link.strip_prefix(crate::nt_mount_mgr::NT_LINK_PREFIX).unwrap_or(&volume.guid_link);
        let names = [volume.device.clone(), volume.guid_link.clone(), format!("{}{guid}", crate::nt_mount_mgr::DOS_DEVICES_LINK_PREFIX), format!(r"\\.\{guid}")];
        let rest = names.iter().find_map(|name| strip_prefix_ignore_case(raw, name).filter(|rest| rest.starts_with('\\')));
        if let Some(rest) = rest { return Some(format!("{}{}{rest}", crate::nt_mount_mgr::NT_LINK_PREFIX, drive_link_name(volume.index))); }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::{volume_device_index, volume_drive_path, names_volume_device, DriveRoot};

    fn roots() -> [DriveRoot; 1] { [DriveRoot { index: 2, path: "/windows/c".into() }] }

    #[test]
    fn bare_volume_aliases_resolve_to_their_volume_owner() {
        let roots = roots();
        assert!(names_volume_device(r"\\.\Volume{00000000-0000-0000-0000-000000000043}"));
        assert_eq!(volume_device_index(r"\\.\Volume{00000000-0000-0000-0000-000000000043}", &roots), Some(2));
        assert_eq!(volume_device_index(r"\??\Volume{00000000-0000-0000-0000-000000000043}", &roots), Some(2));
        assert_eq!(volume_drive_path(r"\\.\Volume{00000000-0000-0000-0000-000000000043}\users", &roots),
            Some(r"\??\C:\users".into()));
    }
}
