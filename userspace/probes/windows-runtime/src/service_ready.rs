//! Service readiness (`31x§2`): the main process of a `Type=notify` unit
//! sends `READY=1` as one datagram to the socket the service manager names in
//! `NOTIFY_SOCKET`; a leading `@` names the abstract namespace, otherwise the
//! value is an absolute path. Machine setup reports ready once the install is
//! exported and keeps serving the setup account's HKCU, which the machine
//! services the install started read for as long as they run.

use std::io;
use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr, UnixDatagram};

/// Variable the service manager sets to its notification socket.
pub const NOTIFY_SOCKET: &str = "NOTIFY_SOCKET";
/// Readiness message.
pub const READY: &[u8] = b"READY=1";
const ABSTRACT: char = '@';
const ABSOLUTE: char = '/';

/// Notification address one `NOTIFY_SOCKET` value names; a value that is
/// neither abstract nor absolute is refused. # C: O(value)
pub fn address(value: &str) -> io::Result<SocketAddr> {
    if let Some(name) = value.strip_prefix(ABSTRACT) { return SocketAddr::from_abstract_name(name.as_bytes()); }
    if value.starts_with(ABSOLUTE) { return SocketAddr::from_pathname(value); }
    Err(io::Error::new(io::ErrorKind::InvalidInput, "notification socket is neither abstract nor absolute"))
}

/// Report readiness to the manager `socket` names. `Ok(false)` when no
/// manager waits (unset or empty), as for a run outside a notify unit.
/// # C: one datagram
pub fn notify_ready(socket: Option<&str>) -> io::Result<bool> {
    let Some(value) = socket.filter(|value| !value.is_empty()) else { return Ok(false) };
    let address = address(value)?;
    UnixDatagram::unbound()?.send_to_addr(READY, &address)?;
    Ok(true)
}

#[cfg(test)]
#[path = "tests/service_ready.rs"]
mod tests;
