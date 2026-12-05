//! Kernel half of an NT child's registry connection: a new AF_UNIX stream
//! connected to the service address its creator's endpoint recorded, made in
//! the creator's context through the same resolution, permission and socket
//! admission `socket(2)` plus `connect(2)` apply to the launcher.

use alloc::sync::Arc;
#[cfg(target_arch = "x86_64")]
use sched::nt_object::NtRegistryEndpoint;

/// Connect a new endpoint to `parent`'s service for a child process.
/// # C: O(path) plus connect admission
/// # Sleeps: yes, while the service listener's backlog is full
#[cfg(target_arch = "x86_64")]
pub(crate) fn for_child(parent: &Arc<NtRegistryEndpoint>) -> Result<Arc<NtRegistryEndpoint>, u64> {
    crate::nt_registry_endpoint::child_endpoint(parent, connect_service)
}

/// Open one AF_UNIX stream file connected to `service`, as the calling task:
/// a child's request connection, or a notification stream (`nt_registry/channel.rs`).
pub(crate) fn connect_service(service: &[u8]) -> Result<vfs::FileRef, u64> {
    let refused = crate::nt_registry_endpoint::child_connection_status();
    let cur = sched::live::current().ok_or(refused)?;
    let namespace = cur.network_namespace_snapshot().ok_or(refused)?;
    let address = crate::namei_common::resolve_unix_addr(service.to_vec()).map_err(|_| refused)?;
    let sock = Arc::new(net::sock::InetSocket::new_unix_in(namespace));
    let inode = net::sock::make_inet_socket_inode(Arc::clone(&sock));
    crate::s041_socket::admit_created_socket(&inode).map_err(|_| refused)?;
    net::sock::connect(&sock, net::sock::RemoteAddr::Unix(address), false).map_err(|_| refused)?;
    let dentry = vfs::dcache::d_alloc_pseudo("socket", Arc::clone(&inode), &crate::anon_dname::SOCKET_OPS);
    let file = vfs::File::new_anonymous(inode, dentry, vfs::OpenFlags::O_RDWR,
        crate::pathresolve::file_cred_for(cur).ok_or(refused)?);
    net::bind_file(&file, &sock);
    Ok(file)
}
