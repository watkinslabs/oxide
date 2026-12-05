//! The session desktop's display (`31e§6`): the session's owner
//! (`windows-desktop`, one per graphical session) starts the compositor
//! bridge child, waits for its readiness and binds it; every NT process the
//! session's desktop holds is served by that one connection. The child is
//! spawned with `posix_spawn`.

use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::ffi::{CStr, CString};
use std::time::{Duration, Instant};

/// A child already reaped by `Session::wait`.
const REAPED: libc::pid_t = -1;
/// Descriptor the bridge child inherits for its readiness notification, past stdio.
const READY_FD: RawFd = 3;
/// One byte written by the child once its monitor snapshot is queued on the bridge.
const READY_TOKEN: u8 = b'R';
/// Liveness bound only. A child that dies reports as EOF, and a child that is
/// merely slow to open its display measured a few seconds; this is the service
/// start bound, not a race against display connection.
const READY_TIMEOUT: Duration = Duration::from_secs(90);

/// Why the child never reported itself ready.
#[derive(Debug)]
enum ReadyError { Gone, Timeout, Token(u8), Io(io::Error) }

/// The bridge child and its endpoint. A bound session lives as long as the
/// process; a failed one kills and reaps its child.
pub struct Session {
    child: libc::pid_t,
    endpoint: UnixStream,
    ready: Option<OwnedFd>,
}

impl Session {
    /// Describe how the bridge child is doing, for a failure report. A signal
    /// or a silent nonzero exit is the whole diagnosis when the child wrote
    /// nothing, which is exactly the case this exists for.
    fn describe_child(&mut self) -> String {
        let mut status = 0;
        // SAFETY: non-blocking wait for this session's own child pid into a live local.
        match unsafe { libc::waitpid(self.child, &mut status, libc::WNOHANG) } {
            0 => String::from("bridge child still running"),
            pid if pid < 0 => format!("bridge child status unavailable: {}", io::Error::last_os_error()),
            _ if libc::WIFEXITED(status) => format!("bridge child exited with status {}", libc::WEXITSTATUS(status)),
            _ if libc::WIFSIGNALED(status) => format!("bridge child killed by signal {}", libc::WTERMSIG(status)),
            _ => format!("bridge child ended: {status:#x}"),
        }
    }

    /// Block until the bridge child ends; its exit, as `describe_child`
    /// spells it. # C: O(child lifetime)
    pub fn wait(&mut self) -> String {
        let mut status = 0;
        loop {
            // SAFETY: blocking wait for this session's own child pid into a live local.
            let pid = unsafe { libc::waitpid(self.child, &mut status, 0) };
            if pid < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted { continue; }
            if pid < 0 { return format!("bridge child status unavailable: {}", io::Error::last_os_error()); }
            break;
        }
        // Reaped: the pid may be reused, so the drop must not signal it.
        self.child = REAPED;
        if libc::WIFEXITED(status) { format!("bridge child exited with status {}", libc::WEXITSTATUS(status)) }
        else if libc::WIFSIGNALED(status) { format!("bridge child killed by signal {}", libc::WTERMSIG(status)) }
        else { format!("bridge child ended: {status:#x}") }
    }

    /// Block until the child publishes its monitor snapshot and says so. The
    /// kernel handshake that follows then reads data already on the socket.
    /// # C: O(child startup)
    fn await_child_ready(&mut self) -> io::Result<()> {
        let reader = self.ready.take().ok_or_else(|| io::Error::other("readiness descriptor already consumed"))?;
        match await_ready(reader.as_fd(), READY_TIMEOUT) {
            Ok(()) => Ok(()),
            Err(ReadyError::Gone) => Err(io::Error::other(format!(
                "desktop bridge never became ready; {}", self.describe_child()))),
            Err(ReadyError::Timeout) => Err(io::Error::new(io::ErrorKind::TimedOut, format!(
                "desktop bridge not ready after {}s; {}", READY_TIMEOUT.as_secs(), self.describe_child()))),
            Err(ReadyError::Token(byte)) => Err(io::Error::other(format!(
                "desktop bridge sent readiness byte 0x{byte:02x}"))),
            Err(ReadyError::Io(error)) => Err(error),
        }
    }
}

/// Wait for the one readiness byte. EOF is the child's death, and the bound is
/// only there so a wedged display server cannot hang the launcher forever.
fn await_ready(fd: BorrowedFd<'_>, timeout: Duration) -> Result<(), ReadyError> {
    let deadline = Instant::now() + timeout;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() { return Err(ReadyError::Timeout); }
        let mut poll = libc::pollfd { fd: fd.as_raw_fd(), events: libc::POLLIN, revents: 0 };
        let millis = i32::try_from(remaining.as_millis().max(1)).unwrap_or(i32::MAX);
        // SAFETY: one initialized pollfd describing a live borrowed descriptor;
        // poll does not retain the pointer past the call.
        let ready = unsafe { libc::poll(&mut poll, 1, millis) };
        if ready < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted { continue; }
            return Err(ReadyError::Io(error));
        }
        if ready == 0 { return Err(ReadyError::Timeout); }
        let mut byte = 0u8;
        // SAFETY: reads at most one byte into a live local from the borrowed
        // readiness descriptor, which poll just reported as readable or hung up.
        let count = unsafe { libc::read(fd.as_raw_fd(), core::ptr::addr_of_mut!(byte).cast(), 1) };
        if count < 0 {
            let error = io::Error::last_os_error();
            if matches!(error.kind(), io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock) { continue; }
            return Err(ReadyError::Io(error));
        }
        if count == 0 { return Err(ReadyError::Gone); }
        if byte != READY_TOKEN { return Err(ReadyError::Token(byte)); }
        return Ok(());
    }
}

/// Close-on-exec pipe whose write end the child inherits at READY_FD.
fn ready_pipe() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [0 as RawFd; 2];
    // SAFETY: pipe2 fills exactly two descriptors in this local array on success
    // and the raw values are wrapped in owning handles immediately.
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 { return Err(io::Error::last_os_error()); }
    // SAFETY: both descriptors are fresh from a successful pipe2 and unowned.
    Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
}

impl Drop for Session {
    fn drop(&mut self) {
        let _ = self.endpoint.shutdown(std::net::Shutdown::Both);
        if self.child == REAPED { return; }
        // SAFETY: kill and reap this session's own child pid.
        unsafe { libc::kill(self.child, libc::SIGKILL); libc::waitpid(self.child, core::ptr::null_mut(), 0); }
    }
}

/// Compositor bridge program.
const BRIDGE: &CStr = c"/usr/local/bin/windows-compositor";

/// Start the bridge, wait for its readiness, and bind it as the session
/// desktop's display: the kernel joins the binder to the session desktop
/// first (`31e§6`). The session lives as long as its owner holds it.
/// # C: O(process start + compositor handshake)
pub fn start() -> io::Result<Session> {
    let mut session = spawn_bridge(BRIDGE, &[c"--fd", c"0", c"--ready-fd", c"3"])?;
    // The kernel's handshake is a backstop, not a race with X startup: wait
    // here for the bridge to report itself ready first.
    session.await_child_ready()?;
    // The display this owner's bridge reaches, as the session's environment
    // names it, published on the session desktop with the bind.
    let address = display_address(|name| std::env::var_os(name));
    // SAFETY: the descriptor remains owned by session through binding and the
    // address block outlives the call. The kernel validates and retains the
    // connected socket capability and copies the block.
    let status = unsafe {
        libc::syscall(syscall::nt::NtService::BindCompositor.entry() as libc::c_long,
            session.endpoint.as_raw_fd() as libc::c_long, address.as_ptr() as libc::c_long, address.len() as libc::c_long)
    };
    if status == -1 { return Err(io::Error::last_os_error()); }
    if status != 0 {
        return Err(io::Error::other(format!("desktop bridge rejected: NTSTATUS 0x{status:08x}; {}",
            session.describe_child())));
    }
    Ok(session)
}

/// The display address block a bind publishes: each set, non-empty
/// `syscall::nt_compositor::DISPLAY_VARIABLES` entry as `NAME=value\0`.
/// # C: O(variables)
pub fn display_address(lookup: impl Fn(&str) -> Option<std::ffi::OsString>) -> Vec<u8> {
    let mut block = Vec::new();
    for name in syscall::nt_compositor::DISPLAY_VARIABLES {
        let Some(value) = lookup(name).filter(|value| !value.is_empty()) else { continue };
        block.extend_from_slice(name.as_bytes()); block.push(b'=');
        block.extend_from_slice(std::os::unix::ffi::OsStrExt::as_bytes(value.as_os_str())); block.push(0);
    }
    block
}

/// Spawn `program` with the bridge endpoint at fd 0, stdout on /dev/null,
/// stderr inherited and the readiness pipe at `READY_FD`. # C: O(spawn)
fn spawn_bridge(program: &CStr, args: &[&CStr]) -> io::Result<Session> {
    let (endpoint, peer) = UnixStream::pair()?;
    let peer: OwnedFd = peer.into();
    let (reader, writer) = ready_pipe()?;
    let mut argv: Vec<*mut libc::c_char> = core::iter::once(program).chain(args.iter().copied()).map(|arg| arg.as_ptr().cast_mut()).collect();
    argv.push(core::ptr::null_mut());
    let environ: Vec<CString> = std::env::vars_os().filter_map(|(name, value)| {
        let mut entry = std::os::unix::ffi::OsStrExt::as_bytes(name.as_os_str()).to_vec();
        entry.push(b'='); entry.extend_from_slice(std::os::unix::ffi::OsStrExt::as_bytes(value.as_os_str()));
        CString::new(entry).ok()
    }).collect();
    let mut envp: Vec<*mut libc::c_char> = environ.iter().map(|entry| entry.as_ptr().cast_mut()).collect();
    envp.push(core::ptr::null_mut());
    let mut pid: libc::pid_t = 0;
    // SAFETY: the file actions object is initialised, used once by posix_spawn
    // and destroyed; every pointer it records (descriptor numbers, the
    // /dev/null path literal) outlives the call, as do argv and envp.
    let rc = unsafe {
        let mut actions: libc::posix_spawn_file_actions_t = core::mem::zeroed();
        libc::posix_spawn_file_actions_init(&mut actions);
        libc::posix_spawn_file_actions_adddup2(&mut actions, peer.as_raw_fd(), 0);
        libc::posix_spawn_file_actions_addopen(&mut actions, 1, c"/dev/null".as_ptr(), libc::O_WRONLY, 0);
        libc::posix_spawn_file_actions_adddup2(&mut actions, writer.as_raw_fd(), READY_FD);
        let rc = libc::posix_spawn(&mut pid, program.as_ptr(), &actions, core::ptr::null(), argv.as_ptr(), envp.as_ptr());
        libc::posix_spawn_file_actions_destroy(&mut actions);
        rc
    };
    if rc != 0 { return Err(io::Error::from_raw_os_error(rc)); }
    drop(writer);
    drop(peer);
    Ok(Session { child: pid, endpoint, ready: Some(reader) })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    #[test]
    fn child_receives_a_duplex_socket_at_fd_zero() {
        let mut session = spawn_bridge(c"/bin/sh", &[c"-c", c"read line; printf '%s' \"$line\" >&0"]).unwrap();
        session.endpoint.set_read_timeout(Some(std::time::Duration::from_secs(2))).unwrap();
        session.endpoint.write_all(b"bridge-capability\n").unwrap();
        let mut reply = [0u8; 17];
        session.endpoint.read_exact(&mut reply).unwrap();
        assert_eq!(&reply, b"bridge-capability");
        assert_eq!(exit_code(&session), 0);
    }

    fn exit_code(session: &Session) -> i32 {
        let mut status = 0;
        // SAFETY: blocking reap of the session's own child into a live local.
        assert_eq!(unsafe { libc::waitpid(session.child, &mut status, 0) }, session.child);
        libc::WEXITSTATUS(status)
    }

    #[test]
    fn failed_spawn_is_not_a_started_bridge() {
        let error = spawn_bridge(c"/nonexistent-oxide-compositor-fixture", &[]);
        assert!(matches!(error, Err(ref e) if e.kind() == io::ErrorKind::NotFound));
    }

    /// A child that never reports readiness must be distinguishable from one
    /// that died: the launcher acts on the notification, not on a timer.
    #[test]
    fn readiness_token_ends_the_wait() {
        let (reader, writer) = ready_pipe().unwrap();
        // SAFETY: writes the single readiness byte to an owned pipe write end.
        assert_eq!(unsafe { libc::write(writer.as_raw_fd(), [READY_TOKEN].as_ptr().cast(), 1) }, 1);
        assert!(await_ready(reader.as_fd(), Duration::from_millis(500)).is_ok());
    }

    #[test]
    fn a_closed_write_end_is_a_dead_child_not_a_timeout() {
        let (reader, writer) = ready_pipe().unwrap();
        drop(writer);
        assert!(matches!(await_ready(reader.as_fd(), Duration::from_secs(5)), Err(ReadyError::Gone)));
    }

    #[test]
    fn a_silent_live_child_times_out() {
        let (reader, _writer) = ready_pipe().unwrap();
        assert!(matches!(await_ready(reader.as_fd(), Duration::from_millis(30)), Err(ReadyError::Timeout)));
    }

    #[test]
    fn a_foreign_byte_is_not_readiness() {
        let (reader, writer) = ready_pipe().unwrap();
        // SAFETY: writes one non-token byte to an owned pipe write end.
        assert_eq!(unsafe { libc::write(writer.as_raw_fd(), [b'X'].as_ptr().cast(), 1) }, 1);
        assert!(matches!(await_ready(reader.as_fd(), Duration::from_millis(500)), Err(ReadyError::Token(b'X'))));
    }

    #[test]
    fn the_child_inherits_a_writable_readiness_fd_past_stdio() {
        let mut session = spawn_bridge(c"/bin/sh", &[c"-c", c"printf R >&3"]).unwrap();
        session.await_child_ready().unwrap();
        assert_eq!(exit_code(&session), 0);
    }

    /// The whole point of the notification: by the time the launcher proceeds,
    /// the monitor record the kernel wants is already queued on the bridge.
    #[test]
    fn monitor_data_is_queued_before_readiness_is_reported() {
        let mut session = spawn_bridge(c"/bin/sh", &[c"-c", c"printf MON >&0; printf R >&3"]).unwrap();
        session.await_child_ready().unwrap();
        session.endpoint.set_read_timeout(Some(std::time::Duration::from_millis(1))).unwrap();
        let mut queued = [0u8; 3];
        session.endpoint.read_exact(&mut queued).unwrap();
        assert_eq!(&queued, b"MON");
    }

    #[test]
    fn a_child_that_dies_before_readiness_reports_the_child_not_a_timeout() {
        let mut session = spawn_bridge(c"/bin/sh", &[c"-c", c"exit 3"]).unwrap();
        let error = session.await_child_ready().unwrap_err();
        assert_ne!(error.kind(), io::ErrorKind::TimedOut);
        assert!(error.to_string().contains("never became ready"), "{error}");
    }
}

#[cfg(test)]
mod address_tests {
    use super::display_address;
    use std::ffi::OsString;

    #[test]
    fn the_bind_publishes_the_set_display_variables_nul_terminated() {
        let block = display_address(|name| match name { "DISPLAY" => Some(OsString::from(":0")), "XAUTHORITY" => Some(OsString::from("")), _ => None });
        assert_eq!(block, b"DISPLAY=:0\0");
        assert!(display_address(|_| None).is_empty());
    }
}
