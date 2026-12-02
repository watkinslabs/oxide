//! Socket activation: the listening socket the service manager bound and
//! passed at the first descriptor after stdio (`LISTEN_PID`, `LISTEN_FDS`).
use std::io;
use std::os::unix::io::{FromRawFd, RawFd};
use std::os::unix::net::UnixListener;

/// First passed descriptor.
pub const FIRST_FD: RawFd = 3;
const LISTEN_PID: &str = "LISTEN_PID";
const LISTEN_FDS: &str = "LISTEN_FDS";

/// What the activation variables say about this process. # C: O(1)
#[derive(Debug, Eq, PartialEq)]
pub enum Passed { None, One(RawFd), Invalid }

/// Variables naming another process, or absent, pass nothing; this process
/// with exactly one descriptor passes the listener; any other count or a
/// malformed value is a misconfigured unit. # C: O(1)
pub fn passed(listen_pid: Option<&str>, listen_fds: Option<&str>, pid: u32) -> Passed {
    let (Some(owner), Some(count)) = (listen_pid, listen_fds) else { return Passed::None };
    match owner.parse::<u32>() { Ok(owner) if owner == pid => {}, Ok(_) => return Passed::None, Err(_) => return Passed::Invalid }
    if count == "1" { Passed::One(FIRST_FD) } else { Passed::Invalid }
}

/// Adopt the passed listener, if any; the variables are removed so no child
/// inherits them. # C: O(1) syscalls
pub fn inherited_listener() -> io::Result<Option<UnixListener>> {
    let pid = std::process::id();
    let state = passed(std::env::var(LISTEN_PID).ok().as_deref(), std::env::var(LISTEN_FDS).ok().as_deref(), pid);
    // SAFETY: single-threaded service start; nothing reads the environment concurrently.
    unsafe { std::env::remove_var(LISTEN_PID); std::env::remove_var(LISTEN_FDS); }
    let fd = match state { Passed::None => return Ok(None), Passed::Invalid => return Err(io::Error::other("invalid socket activation variables")), Passed::One(fd) => fd };
    // SAFETY: an all-zero stat is a valid out-buffer that fstat fully overwrites.
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: fstat writes into the local record for the passed descriptor number.
    if unsafe { libc::fstat(fd, &mut stat) } != 0 { return Err(io::Error::last_os_error()); }
    if stat.st_mode & libc::S_IFMT != libc::S_IFSOCK { return Err(io::Error::other("passed descriptor is not a socket")); }
    // SAFETY: FD_CLOEXEC on the passed listener keeps it out of every child this service starts.
    if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } != 0 { return Err(io::Error::last_os_error()); }
    // SAFETY: the service manager passed this descriptor to this process alone; nothing else owns it.
    Ok(Some(unsafe { UnixListener::from_raw_fd(fd) }))
}

#[cfg(test)]
#[path = "activation/tests.rs"]
mod tests;
