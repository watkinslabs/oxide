//! Default profile template (`31x§2`): `C:\users\Default`, the folder tree a
//! new account's profile starts from, as the Windows profile service copies
//! the Default profile at first logon. Machine setup publishes it from the
//! setup account's profile after a completed install, beside the Default user
//! hive (`31ac§3`); `windows-profile` copies it into each account's profile.

use std::ffi::CString;
use std::fs;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};

use crate::profile::{open_dir, ProfileError};

/// Entry of `C:\users` holding the template; a system entry no account takes.
pub const DEFAULT_PROFILE: &str = "Default";
/// Template modes: readable by every account's profile creation, root-written.
pub const TEMPLATE_DIR_MODE: u32 = 0o755;
pub const TEMPLATE_FILE_MODE: u32 = 0o644;
/// Profile-relative directories whose contents are one run's scratch state;
/// the directory itself is part of the template.
pub const VOLATILE_CONTENTS: &[&str] = &["AppData/Local/Temp"];
const STAGING_SUFFIX: &str = ".new";
const RETIRED_SUFFIX: &str = ".old";

/// What one template operation wrote.
#[derive(Debug, Default, Eq, PartialEq)]
pub struct Copied { pub dirs: usize, pub files: usize }

/// Publish the setup account's profile at `source` as `<users>/Default`,
/// replacing the previous template only once the new one is complete.
/// Directories and regular files are copied; a link (a shell folder the
/// installer pointed into the setup account's Unix home) becomes an empty
/// directory, and `VOLATILE_CONTENTS` are left out. # C: O(source tree)
pub fn publish(source: &Path, users: &Path) -> io::Result<Copied> {
    let target = users.join(DEFAULT_PROFILE);
    let staging = users.join(format!("{DEFAULT_PROFILE}{STAGING_SUFFIX}"));
    let retired = users.join(format!("{DEFAULT_PROFILE}{RETIRED_SUFFIX}"));
    for stale in [&staging, &retired] { if fs::symlink_metadata(stale).is_ok() { fs::remove_dir_all(stale)?; } }
    let mut copied = Copied::default();
    template_dir(&staging)?;
    copied.dirs += 1;
    if let Err(error) = publish_tree(source, &staging, Path::new(""), &mut copied) { let _ = fs::remove_dir_all(&staging); return Err(error); }
    if fs::symlink_metadata(&target).is_ok() { retire(&target, &retired, |from, to| fs::rename(from, to))?; }
    fs::rename(&staging, &target)?;
    if fs::symlink_metadata(&retired).is_ok() { fs::remove_dir_all(&retired)?; }
    Ok(copied)
}

/// Move the previous template aside. A directory a union mount cannot move
/// (one from a lower layer, `EXDEV`, as `rename(2)` documents) is removed in
/// place instead: account sessions wait for setup, so none reads the gap.
/// # C: O(template tree) on the fallback
pub fn retire(target: &Path, retired: &Path, rename: impl Fn(&Path, &Path) -> io::Result<()>) -> io::Result<()> {
    match rename(target, retired) {
        Err(error) if error.kind() == io::ErrorKind::CrossesDevices => fs::remove_dir_all(target),
        other => other,
    }
}

fn publish_tree(source: &Path, target: &Path, relative: &Path, copied: &mut Copied) -> io::Result<()> {
    if VOLATILE_CONTENTS.iter().any(|volatile| relative == Path::new(volatile)) { return Ok(()); }
    let mut entries: Vec<_> = fs::read_dir(source)?.collect::<Result<_, _>>()?;
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let kind = entry.file_type()?;
        let (from, to, inner) = (entry.path(), target.join(entry.file_name()), relative.join(entry.file_name()));
        if kind.is_dir() { template_dir(&to)?; copied.dirs += 1; publish_tree(&from, &to, &inner, copied)?; }
        else if kind.is_symlink() { template_dir(&to)?; copied.dirs += 1; }
        else if kind.is_file() {
            fs::copy(&from, &to)?;
            fs::set_permissions(&to, fs::Permissions::from_mode(TEMPLATE_FILE_MODE))?;
            copied.files += 1;
        }
    }
    Ok(())
}

fn template_dir(path: &Path) -> io::Result<()> {
    fs::DirBuilder::new().mode(TEMPLATE_DIR_MODE).create(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(TEMPLATE_DIR_MODE))
}

/// Copy every template entry missing from `<users>/<name>` into it, owned by
/// `uid:gid`. Existing entries are never replaced, followed or re-owned, so a
/// second logon copies nothing and the account's own changes stand. Every
/// step is relative to a descriptor opened without following links: the
/// profile is account-controlled and this runs as root. # C: O(template tree)
pub fn copy_into(template: &Path, users: &Path, name: &str, uid: u32, gid: u32) -> Result<Copied, ProfileError> {
    let root = open_dir(None, users)?;
    let profile = open_dir(Some(&root), Path::new(name))?;
    let stat = crate::profile::fstat(&profile)?;
    if stat.st_uid != uid { return Err(ProfileError::Owner { expected: uid, actual: stat.st_uid }); }
    let mut copied = Copied::default();
    copy_tree(template, &profile, uid, gid, &mut copied)?;
    Ok(copied)
}

fn copy_tree(source: &Path, target: &OwnedFd, uid: u32, gid: u32, copied: &mut Copied) -> Result<(), ProfileError> {
    let mut entries: Vec<_> = fs::read_dir(source).and_then(|dir| dir.collect::<Result<Vec<_>, _>>()).map_err(ProfileError::Io)?;
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let kind = entry.file_type().map_err(ProfileError::Io)?;
        let leaf = CString::new(entry.file_name().as_bytes()).map_err(|_| ProfileError::InvalidName)?;
        if kind.is_dir() {
            // SAFETY: mkdirat names the live target descriptor and a NUL-terminated leaf.
            let created = unsafe { libc::mkdirat(target.as_raw_fd(), leaf.as_ptr(), TEMPLATE_DIR_MODE) } == 0;
            if !created && io::Error::last_os_error().raw_os_error() != Some(libc::EEXIST) { return Err(ProfileError::Io(io::Error::last_os_error())); }
            // An existing non-directory or link is the account's; leave it.
            let Ok(child) = open_dir(Some(target), Path::new(&entry.file_name())) else { continue };
            if created { own(&child, uid, gid)?; copied.dirs += 1; }
            copy_tree(&entry.path(), &child, uid, gid, copied)?;
        } else if kind.is_file() {
            let flags = libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC;
            // SAFETY: openat names the live target descriptor and a NUL-terminated leaf; O_EXCL never opens an existing entry.
            let fd = unsafe { libc::openat(target.as_raw_fd(), leaf.as_ptr(), flags, TEMPLATE_FILE_MODE) };
            if fd < 0 {
                let error = io::Error::last_os_error();
                if error.raw_os_error() == Some(libc::EEXIST) { continue; }
                return Err(ProfileError::Io(error));
            }
            // SAFETY: openat returned a new descriptor nothing else owns.
            let file = unsafe { OwnedFd::from_raw_fd(fd) };
            own(&file, uid, gid)?;
            let mut bytes = Vec::new();
            fs::File::open(entry.path()).and_then(|mut source| source.read_to_end(&mut bytes)).map_err(ProfileError::Io)?;
            fs::File::from(file).write_all(&bytes).map_err(ProfileError::Io)?;
            copied.files += 1;
        }
    }
    Ok(())
}

fn own(fd: &OwnedFd, uid: u32, gid: u32) -> Result<(), ProfileError> {
    // SAFETY: fchown acts on a descriptor this copy created and holds.
    if unsafe { libc::fchown(fd.as_raw_fd(), uid, gid) } != 0 { return Err(ProfileError::Io(io::Error::last_os_error())); }
    Ok(())
}

/// Template path under `users`. # C: O(1)
pub fn template(users: &Path) -> PathBuf { users.join(DEFAULT_PROFILE) }

#[cfg(test)]
#[path = "tests/default_profile.rs"]
mod tests;
