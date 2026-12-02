//! Per-user Windows profile directory: the privileged step of first logon.
//!
//! `C:\users` is system-owned (`31x§1`). Before an account's user
//! manager starts, a root service creates `C:\users\<account>` owned by that
//! account with mode 0700, as the profile service does on Windows and as a
//! home directory is created at first login on Linux. Everything inside the
//! profile is created later by the account's own prefix setup (`31ab`).

use std::ffi::CString;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::Path;

/// Unix path of `C:\users`: the system drive under the DOS root (`31x`).
pub const USERS_DIR: &str = "/windows/c/users";
/// Owner of `C:\users` in a production image.
pub const USERS_OWNER: u32 = 0;
/// A profile is private to its account.
pub const PROFILE_MODE: u32 = 0o700;
/// Entries of `C:\users` the system owns; an account may not take them.
pub const SYSTEM_PROFILES: &[&str] = &["Public", "Default", "Default User", "All Users"];
/// Device names Windows reserves in every directory.
const RESERVED_DEVICES: &[&str] = &["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"];
const RESERVED_NUMBERED: &[&str] = &["COM", "LPT"];
const INVALID_CHARS: &[char] = &['<', '>', ':', '"', '/', '\\', '|', '?', '*'];
const NAME_MAX: usize = 255;

#[derive(Debug)]
pub enum ProfileError {
    /// The account name is not a valid single Windows file name.
    InvalidName,
    /// The account name is a system entry of `C:\users`.
    SystemName,
    /// `C:\users` is not owned by the system or is writable by others.
    UsersRootInsecure { owner: u32, mode: u32 },
    /// The profile entry exists and is not a directory.
    NotDirectory,
    /// The profile entry is a symbolic link.
    Symlink,
    /// The profile directory exists and belongs to another account.
    Owner { expected: u32, actual: u32 },
    Io(io::Error),
}

/// What `ensure_profile` did.
#[derive(Debug, Eq, PartialEq)]
pub enum ProfileOutcome { Created, Existing }

/// Accept a name that is one Windows file name and no system entry.
/// Comparison against system entries ignores case, as the profile list does.
/// # C: O(name)
pub fn validate_name(name: &str) -> Result<(), ProfileError> {
    let invalid = name.is_empty() || name.len() > NAME_MAX || name == "." || name == ".."
        || name.ends_with('.') || name.ends_with(' ')
        || name.chars().any(|c| (c as u32) < 0x20 || INVALID_CHARS.contains(&c));
    if invalid { return Err(ProfileError::InvalidName); }
    let stem = name.split('.').next().unwrap_or(name);
    let device = RESERVED_DEVICES.iter().any(|device| stem.eq_ignore_ascii_case(device))
        || RESERVED_NUMBERED.iter().any(|prefix| stem.len() == 4 && stem.as_bytes()[..3].eq_ignore_ascii_case(prefix.as_bytes()) && matches!(stem.as_bytes()[3], b'1'..=b'9'));
    if device { return Err(ProfileError::InvalidName); }
    if SYSTEM_PROFILES.iter().any(|system| name.eq_ignore_ascii_case(system)) { return Err(ProfileError::SystemName); }
    Ok(())
}

/// Create `<users>/<name>` for `uid:gid` with mode 0700, or accept it when it
/// already exists as that account's directory. An existing directory is never
/// re-owned or re-moded: a foreign owner is an error, not something to take.
/// `users_owner` is the required owner of `users`, which must also be
/// unwritable by group and others. # C: O(1) syscalls
pub fn ensure_profile(users: &Path, users_owner: u32, name: &str, uid: u32, gid: u32) -> Result<ProfileOutcome, ProfileError> {
    validate_name(name)?;
    let root = open_dir(None, users)?;
    let root_stat = fstat(&root)?;
    let mode = root_stat.st_mode & 0o7777;
    if root_stat.st_uid != users_owner || mode & 0o022 != 0 { return Err(ProfileError::UsersRootInsecure { owner: root_stat.st_uid, mode }); }
    let leaf = CString::new(name).map_err(|_| ProfileError::InvalidName)?;
    // SAFETY: mkdirat names a live directory descriptor and a NUL-terminated leaf.
    let created = unsafe { libc::mkdirat(root.as_raw_fd(), leaf.as_ptr(), PROFILE_MODE) } == 0;
    if !created {
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::EEXIST) { return Err(ProfileError::Io(error)); }
    }
    let profile = match open_dir(Some(&root), Path::new(name)) {
        Ok(fd) => fd,
        Err(error) => { if created { remove(&root, &leaf); } return Err(error); }
    };
    if created {
        // SAFETY: fchown/fchmod act on the descriptor of the directory just created.
        let owned = unsafe { libc::fchown(profile.as_raw_fd(), uid, gid) } == 0
            && unsafe { libc::fchmod(profile.as_raw_fd(), PROFILE_MODE) } == 0;
        if !owned {
            let error = io::Error::last_os_error();
            drop(profile);
            remove(&root, &leaf);
            return Err(ProfileError::Io(error));
        }
        return Ok(ProfileOutcome::Created);
    }
    let stat = fstat(&profile)?;
    if stat.st_uid != uid { return Err(ProfileError::Owner { expected: uid, actual: stat.st_uid }); }
    Ok(ProfileOutcome::Existing)
}

pub(crate) fn open_dir(parent: Option<&OwnedFd>, path: &Path) -> Result<OwnedFd, ProfileError> {
    let name = CString::new(path.as_os_str().as_encoded_bytes()).map_err(|_| ProfileError::InvalidName)?;
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    let dirfd = parent.map_or(libc::AT_FDCWD, |fd| fd.as_raw_fd());
    // SAFETY: openat receives a live directory descriptor or AT_FDCWD and a NUL-terminated name.
    let fd = unsafe { libc::openat(dirfd, name.as_ptr(), flags) };
    if fd < 0 {
        let error = io::Error::last_os_error();
        if !matches!(error.raw_os_error(), Some(libc::ELOOP) | Some(libc::ENOTDIR)) { return Err(ProfileError::Io(error)); }
        // Both refusals name a non-directory; the entry itself says which.
        // SAFETY: an all-zero stat is a valid out-buffer that fstatat fully overwrites.
        let mut stat: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: fstatat reads the entry without following it into the local record.
        let link = unsafe { libc::fstatat(dirfd, name.as_ptr(), &mut stat, libc::AT_SYMLINK_NOFOLLOW) } == 0
            && stat.st_mode & libc::S_IFMT == libc::S_IFLNK;
        return Err(if link { ProfileError::Symlink } else { ProfileError::NotDirectory });
    }
    // SAFETY: openat returned a new descriptor that nothing else owns.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

pub(crate) fn fstat(fd: &OwnedFd) -> Result<libc::stat, ProfileError> {
    // SAFETY: an all-zero stat is a valid out-buffer that fstat fully overwrites.
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: fstat writes into the local stat record for a live descriptor.
    if unsafe { libc::fstat(fd.as_raw_fd(), &mut stat) } != 0 { return Err(ProfileError::Io(io::Error::last_os_error())); }
    Ok(stat)
}

fn remove(root: &OwnedFd, leaf: &CString) {
    // SAFETY: unlinkat removes only the empty directory this call created under the live root descriptor.
    unsafe { libc::unlinkat(root.as_raw_fd(), leaf.as_ptr(), libc::AT_REMOVEDIR); }
}

#[cfg(test)]
#[path = "tests/profile.rs"]
mod tests;
