//! Target-independent admission for NT registry endpoints.  The launcher
//! connects the registry under its own credentials and namespaces and hands
//! the connected descriptor across; each NT child then connects anew to the
//! service address that stream reached, in its creator's context, exactly as
//! the launcher's own connect did.  This module owns the decisions about the
//! supplied descriptor, the recorded service address, and a transaction
//! attempted without an endpoint.

/// `NtExecRequest` supplies no registry endpoint.
pub const NO_ENDPOINT: i32 = syscall::nt_exec::NO_REGISTRY_ENDPOINT;
const STATUS_INVALID_PARAMETER: u64 = 0xc000_000d;
const STATUS_ACCESS_DENIED: u64 = 0xc000_0022;

/// What one handoff's registry descriptor field selects.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Endpoint {
    /// The launch declines a registry; NT registry calls stay unserviced.
    Absent,
    /// Resolve this descriptor in the caller's table and retain the file.
    Descriptor(i32),
    /// The field cannot name a descriptor; the whole handoff is rejected.
    Rejected(u64),
}

/// Classify the raw 32-bit descriptor field of one execution request.
/// Only `NO_ENDPOINT` means absent: every other negative value is a caller
/// error rather than a silent decline, because a launcher that intended an
/// endpoint and computed a bad descriptor must not start without a registry.
pub const fn classify(raw: i32) -> Endpoint {
    if raw == NO_ENDPOINT { return Endpoint::Absent; }
    if raw < 0 { return Endpoint::Rejected(STATUS_INVALID_PARAMETER); }
    Endpoint::Descriptor(raw)
}

/// Status for a registry transaction attempted by a process whose launch
/// admitted no endpoint.  This is a refusal, never a fabricated success and
/// never an empty result that a caller could read as "key absent".
pub const fn no_endpoint_status() -> u64 { STATUS_ACCESS_DENIED }

/// Status for a handoff whose descriptor names no connected stream socket.
pub const fn not_a_socket_status() -> u64 { STATUS_INVALID_PARAMETER }

/// Service address recorded from the admitted stream's peer name, as
/// `getpeername` reports it: `None` for a socket that is not a connected
/// AF_UNIX stream, `Some(None)` for an unnamed peer.  Every NT child connects
/// to this address, so a launch whose service has no name is refused rather
/// than admitted with a registry its children could never reach.
/// # C: O(address)
pub fn service_address(peer: Option<Option<alloc::vec::Vec<u8>>>) -> Result<alloc::vec::Vec<u8>, u64> {
    match peer {
        None => Err(not_a_socket_status()),
        Some(Some(address)) if !address.is_empty() => Ok(address),
        Some(_) => Err(STATUS_INVALID_PARAMETER),
    }
}

/// The registry endpoint an NT child starts with: a new connection, made by
/// `connect` to the service address the creator's endpoint reached.  Never
/// the creator's own stream, whose gate and framing belong to that process.
/// # C: O(address) plus `connect`
#[cfg(any(test, target_arch = "x86_64"))]
pub fn child_endpoint<S>(parent: &alloc::sync::Arc<sched::nt_object::NtRegistryEndpoint<S>>,
    connect: impl FnOnce(&[u8]) -> Result<S, u64>) -> Result<alloc::sync::Arc<sched::nt_object::NtRegistryEndpoint<S>>, u64> {
    let stream = connect(parent.service())?;
    Ok(alloc::sync::Arc::new(sched::nt_object::NtRegistryEndpoint::new(stream, parent.service().to_vec())))
}

/// Status of an NT process creation whose new registry connection failed:
/// the service refused or vanished, and a child without its own connection
/// would have no registry at all; a notification stream that cannot connect
/// is refused the same way.
pub const fn child_connection_status() -> u64 { STATUS_ACCESS_DENIED }

#[cfg(test)]
#[path = "tests/nt_registry_endpoint.rs"]
mod tests;
