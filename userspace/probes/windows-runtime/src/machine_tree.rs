//! Machine tree authority (`31x§2`). The system folder's and the per-machine
//! install folders' Windows descriptors grant Administrators modify on
//! `C:\windows`, `C:\Program Files` and `C:\Program Files (x86)` and full
//! control inherited by every folder below, while shipped files keep their
//! installer-only descriptors; an elevated installer adds its product folder
//! there. The system drive's root takes the same grant for itself alone:
//! an administrative install's target folder sits there, while the profile
//! and data trees below it keep their own owners. The Unix form: every directory of the tree is
//! group-owned by the administrators group, group-writable, setgid (entries
//! created in it inherit the group) and sticky (an administrator removes or
//! replaces only entries it owns, never the installer's). Files are left as
//! the install wrote them. Machine setup applies it after a completed install.

use std::fs;
use std::io;
use std::os::unix::fs::{lchown, MetadataExt, PermissionsExt};
use std::path::Path;

/// Mode bits every machine-tree directory carries beyond its own.
pub const DIR_GRANT: u32 = 0o3020;

/// What one pass changed.
#[derive(Debug, Default, Eq, PartialEq)]
pub struct Granted { pub dirs: usize }

/// Mode of a machine-tree directory whose mode was `mode`. # C: O(1)
pub const fn granted_dir_mode(mode: u32) -> u32 { (mode & 0o7777) | DIR_GRANT }

/// Grant `gid` every administrator tree (`winlayout::ADMINISTRATOR_TREES`)
/// and every administrator folder alone (`winlayout::ADMINISTRATOR_FOLDERS`)
/// found below `base` (`/` in production); one the install did not create
/// grants nothing. # C: O(trees)
pub fn grant_machine(base: &Path, gid: u32) -> io::Result<Granted> {
    let mut granted = Granted::default();
    let named = |path: &Path, error: io::Error| io::Error::new(error.kind(), format!("{}: {error}", path.display()));
    for tree in winlayout::ADMINISTRATOR_TREES {
        let root = base.join(tree.trim_start_matches('/'));
        granted.dirs += grant(&root, gid).map_err(|error| named(&root, error))?.dirs;
    }
    for folder in winlayout::ADMINISTRATOR_FOLDERS {
        let dir = base.join(folder.trim_start_matches('/'));
        match fs::symlink_metadata(&dir) {
            Ok(meta) if meta.file_type().is_dir() => { grant_one(&dir, gid, &meta).map_err(|error| named(&dir, error))?; granted.dirs += 1; }
            Ok(_) => return Err(named(&dir, io::Error::new(io::ErrorKind::InvalidInput, "machine folder is not a directory"))),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(named(&dir, error)),
        }
    }
    Ok(granted)
}

/// Grant `gid` the tree at `root`: each directory, `root` included, takes
/// group `gid` and `granted_dir_mode`. Links are never followed and files are
/// untouched. A missing `root` grants nothing. # C: O(tree)
pub fn grant(root: &Path, gid: u32) -> io::Result<Granted> {
    let mut granted = Granted::default();
    match fs::symlink_metadata(root) {
        Ok(meta) if meta.file_type().is_dir() => grant_dir(root, gid, &meta, &mut granted)?,
        Ok(_) => return Err(io::Error::new(io::ErrorKind::InvalidInput, "machine tree root is not a directory")),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    Ok(granted)
}

/// One directory takes group `gid` and `granted_dir_mode`. # C: O(1)
fn grant_one(dir: &Path, gid: u32, meta: &fs::Metadata) -> io::Result<()> {
    if meta.gid() != gid { lchown(dir, None, Some(gid))?; }
    let mode = granted_dir_mode(meta.mode());
    if meta.mode() & 0o7777 != mode { fs::set_permissions(dir, fs::Permissions::from_mode(mode))?; }
    Ok(())
}

fn grant_dir(dir: &Path, gid: u32, meta: &fs::Metadata, granted: &mut Granted) -> io::Result<()> {
    grant_one(dir, gid, meta)?;
    granted.dirs += 1;
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let meta = fs::symlink_metadata(entry.path())?;
        if meta.file_type().is_dir() { grant_dir(&entry.path(), gid, &meta, granted)?; }
    }
    Ok(())
}

#[cfg(test)]
#[path = "tests/machine_tree.rs"]
mod tests;
