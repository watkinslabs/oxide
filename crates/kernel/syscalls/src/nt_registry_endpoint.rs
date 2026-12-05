//! Target-independent decisions for NT registry endpoints. A parentless
//! start connects the account's service (`31e§5`); each NT child connects
//! anew to the service address its creator's endpoint reached, in its
//! creator's context. A transaction without an endpoint is refused.

const STATUS_ACCESS_DENIED: u64 = 0xc000_0022;

/// Status for a registry transaction attempted by a process with no
/// endpoint.  This is a refusal, never a fabricated success and
/// never an empty result that a caller could read as "key absent".
pub const fn no_endpoint_status() -> u64 { STATUS_ACCESS_DENIED }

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
