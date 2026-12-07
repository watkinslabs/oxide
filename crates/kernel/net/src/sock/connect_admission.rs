//! Lifecycle-locked INET connect admission and commit.

use alloc::sync::Arc;

use super::{ConnectAdmission, InetSocket, NetError, RemoteAddr, SockKind, SockLockClass};
use super::connect_state::ConnectStep;

enum ConnectKind {
    Udp,
    Tcp,
    Raw4(Arc<crate::raw4::Raw4Endpoint>),
    Raw6(Arc<crate::raw6::Raw6Endpoint>),
    /// A connect issued while this connection's handshake is in flight.
    Await(Arc<crate::stack::TcpEntry>),
    /// The attempt completed since the last connect, which reports it.
    Settled,
}

/// Successful generic/TCP-state admission retaining the socket lifecycle lock.
pub struct ConnectTransaction<'a> {
    sock: &'a InetSocket,
    local_port: sync::Guard<'a, Option<u16>, SockLockClass>,
    kind: ConnectKind,
    protocol: Option<u32>,
}

/// Run generic connect security and TCP state admission before cgroup policy. # C: O(1)
pub fn preflight_connect(sock: &InetSocket) -> Result<ConnectTransaction<'_>, NetError> {
    let admission = super::admit_connect(sock)?;
    preflight_connect_admitted(sock, admission)
}

/// Retain lifecycle state after generic connect security already succeeded. # C: O(1)
pub fn preflight_connect_admitted(sock: &InetSocket, _admission: ConnectAdmission)
    -> Result<ConnectTransaction<'_>, NetError>
{
    let local_port = sock.local_port.lock();
    if sock.released.load(core::sync::atomic::Ordering::Acquire) {
        return Err(NetError::Einval);
    }
    let kind = sock.kind.lock();
    let (kind, protocol) = match &*kind {
        SockKind::Udp => (ConnectKind::Udp, Some(crate::addr::IpProto::Udp as u32)),
        SockKind::TcpInit | SockKind::TcpConn(_) | SockKind::TcpListener(_) => {
            let step = super::connect_state::connect_step(sock.conn_state(),
                super::connect_state::transport(&kind), sock.fastopen_deferred.lock().is_some());
            let entry = match &*kind { SockKind::TcpConn(entry) => Some(entry.clone()), _ => None };
            drop(kind);
            match (step, entry) {
                (ConnectStep::Start, _) =>
                    (ConnectKind::Tcp, Some(crate::addr::IpProto::Tcp as u32)),
                (ConnectStep::Fail(error), _) => return Err(error),
                (ConnectStep::Await, Some(entry)) => (ConnectKind::Await(entry), None),
                (ConnectStep::Complete, _) => {
                    sock.set_conn_state(super::connect_state::SS_CONNECTED);
                    (ConnectKind::Settled, None)
                }
                (ConnectStep::Reap, Some(entry)) => {
                    let error = crate::sock_error::terminal_connect_error(sock.error.take());
                    if !sock.released.load(core::sync::atomic::Ordering::Acquire) {
                        let mut local_port = local_port;
                        super::tcp_disconnect::tcp_disconnect_locked(sock, &mut local_port, &entry);
                    }
                    return Err(error);
                }
                // A deferred fast-open handshake has no connection to wait on
                // or reap; the ladder reports it before reaching these.
                (ConnectStep::Await | ConnectStep::Reap, None) => return Err(NetError::Einval),
            }
        }
        SockKind::Raw4(endpoint) => (ConnectKind::Raw4(endpoint.clone()), None),
        SockKind::Raw6(endpoint) => (ConnectKind::Raw6(endpoint.clone()), None),
        _ => return Err(NetError::Einval),
    };
    Ok(ConnectTransaction { sock, local_port, kind, protocol })
}

impl ConnectTransaction<'_> {
    /// Socket type/protocol presented to cgroup sockaddr policy. # C: O(1)
    pub fn transport(&self) -> Option<(u32, u32)> {
        self.protocol.map(|protocol| (
            self.sock.opts.so_type.load(core::sync::atomic::Ordering::Acquire) as u32,
            protocol,
        ))
    }

    /// Whether this transaction owns a datagram socket. # C: O(1)
    pub fn is_udp(&self) -> bool { matches!(self.kind, ConnectKind::Udp) }

    /// Snapshot IPV6_V6ONLY while the lifecycle transaction remains active. # C: O(1)
    pub fn ipv6_v6only(&self) -> bool {
        self.sock.opts.ipv6_v6only.load(core::sync::atomic::Ordering::Acquire) != 0
    }

    /// Open the connection with the caller's first bytes in the SYN, as
    /// `MSG_FASTOPEN` and the write after a deferred `connect` ask for.
    /// Returns the connection and how many of those bytes rode the SYN —
    /// zero when the ladder declined to fast open, which is an ordinary
    /// handshake and not an error. # C: O(N + xmit)
    pub(crate) fn commit_write(self, addr: RemoteAddr, data: &[u8])
        -> Result<(Arc<crate::stack::TcpEntry>, usize), NetError>
    {
        let Self { sock, mut local_port, kind, .. } = self;
        let source = crate::tcp_fastopen::Source::Write;
        let open = match (kind, addr) {
            (ConnectKind::Tcp, RemoteAddr::Inet { ip, port })
                if sock.family.load(core::sync::atomic::Ordering::Acquire)
                    == super::AF_INET6 =>
            {
                super::tcp_lifecycle::connect_tcp4_mapped_locked(
                    sock, &mut local_port, ip, port, source, data)?
            }
            (ConnectKind::Tcp, RemoteAddr::Inet { ip, port }) =>
                super::tcp_lifecycle::connect_tcp4_locked(
                    sock, &mut local_port, ip, port, source, data)?,
            (ConnectKind::Tcp, RemoteAddr::Inet6 { ip, port, scope_id }) => {
                if let Some(ip) = crate::inet_tx::tcp6_mapped_destination(
                    ip,
                    sock.opts.ipv6_v6only.load(core::sync::atomic::Ordering::Acquire) != 0,
                )? {
                    super::tcp_lifecycle::connect_tcp4_mapped_locked(
                        sock, &mut local_port, ip, port, source, data)?
                } else {
                    apply_tcp6_scope(sock, ip, scope_id)?;
                    sock.peer6_scope.store(scope_id, core::sync::atomic::Ordering::Release);
                    super::tcp_lifecycle::connect_tcp6_locked(
                        sock, &mut local_port, ip, port, source, data)?
                }
            }
            _ => return Err(NetError::Eopnotsupp),
        };
        drop(local_port);
        let opened = if matches!(open, super::tcp_lifecycle::TcpOpen::Deferred) {
            super::fastopen_result::Opened::Deferred
        } else { super::fastopen_result::Opened::Started };
        super::fastopen_result::write_open_result(opened)?;
        sock.set_conn_state(super::connect_state::SS_CONNECTING);
        match open {
            super::tcp_lifecycle::TcpOpen::Opened { entry, carried } => Ok((entry, carried)),
            super::tcp_lifecycle::TcpOpen::Deferred => unreachable!(),
        }
    }

    /// Publish a rewritten destination without reopening the lifecycle race. # C: O(N + wait)
    pub fn commit(self, addr: RemoteAddr, nonblock: bool) -> Result<(), NetError> {
        let Self { sock, mut local_port, kind, .. } = self;
        match (kind, addr) {
            (ConnectKind::Udp, RemoteAddr::Inet { ip, port })
                if sock.family.load(core::sync::atomic::Ordering::Acquire)
                    == super::AF_INET6 =>
            {
                crate::sock_v6::connect_udp6_locked(
                    sock, &mut local_port, crate::Ipv6Addr::from_v4_mapped(ip), port, 0,
                )
            }
            (ConnectKind::Udp, RemoteAddr::Inet { ip, port }) => {
                sock.ensure_bound_locked(&mut local_port)?;
                let ip = super::connect_dest::v4(ip, *sock.local_ip.lock());
                *sock.peer.lock() = Some((ip, port));
                Ok(())
            }
            (ConnectKind::Udp, RemoteAddr::Inet6 { ip, port, scope_id }) => {
                crate::inet_tx::validate_udp6_mapped_destination(
                    ip,
                    sock.opts.ipv6_v6only.load(
                        core::sync::atomic::Ordering::Acquire,
                    ) != 0,
                )?;
                crate::sock_v6::connect_udp6_locked(
                    sock, &mut local_port, ip, port, scope_id,
                )
            }
            (ConnectKind::Tcp, RemoteAddr::Inet { ip, port }) => {
                let open = super::tcp_lifecycle::connect_tcp4_locked(
                    sock, &mut local_port, ip, port, crate::tcp_fastopen::Source::Connect, &[],
                )?;
                drop(local_port);
                finish_tcp_connect(sock, open, nonblock)
            }
            (ConnectKind::Tcp, RemoteAddr::Inet6 { ip, port, scope_id }) => {
                if let Some(ip) = crate::inet_tx::tcp6_mapped_destination(
                    ip,
                    sock.opts.ipv6_v6only.load(
                        core::sync::atomic::Ordering::Acquire,
                    ) != 0,
                )? {
                    let open = super::tcp_lifecycle::connect_tcp4_mapped_locked(
                        sock, &mut local_port, ip, port, crate::tcp_fastopen::Source::Connect, &[],
                    )?;
                    drop(local_port);
                    return finish_tcp_connect(sock, open, nonblock);
                }
                apply_tcp6_scope(sock, ip, scope_id)?;
                sock.peer6_scope.store(scope_id, core::sync::atomic::Ordering::Release);
                let open = super::tcp_lifecycle::connect_tcp6_locked(
                    sock, &mut local_port, ip, port, crate::tcp_fastopen::Source::Connect, &[],
                )?;
                drop(local_port);
                finish_tcp_connect(sock, open, nonblock)
            }
            (ConnectKind::Await(entry), _) => {
                drop(local_port);
                if nonblock { return Err(NetError::Ealready); }
                super::tcp_connect_wait::connect_wait_established(sock, &entry, NetError::Ealready)
            }
            (ConnectKind::Settled, _) => Ok(()),
            (ConnectKind::Raw4(endpoint), RemoteAddr::Inet { ip, .. }) => {
                let iface = super::iface::v4_egress_iface(sock)?;
                if ip.is_broadcast() && sock.opts.base.broadcast.load(
                    core::sync::atomic::Ordering::Acquire,
                ) == 0 {
                    return Err(NetError::Eacces);
                }
                endpoint.connect_routed(ip, iface, super::sock_mark(sock))
            }
            (ConnectKind::Raw6(endpoint), RemoteAddr::Inet6 { ip, scope_id, .. }) => {
                let iface = crate::sock_v6::scoped_iface(sock, ip, scope_id)?;
                endpoint.connect_routed(crate::raw6::Raw6Address::new(ip, scope_id), iface,
                    super::sock_mark(sock))
            }
            _ => Err(NetError::Eafnosupport),
        }
    }
}

/// Apply a link-local TCP peer's explicit scope as `sk_bound_dev_if`. # C: O(N_ifaces)
fn apply_tcp6_scope(sock: &InetSocket, ip: crate::Ipv6Addr, scope_id: u32)
    -> Result<(), NetError>
{
    let scoped = crate::sock_v6::scoped_iface(sock, ip, scope_id)?;
    if scope_id == 0 || !ip.is_link_local() { return Ok(()); }
    let scoped = scoped.ok_or(NetError::Einval)?;
    sock.opts.base.bound_ifindex.store(scoped.raw(), core::sync::atomic::Ordering::Release);
    Ok(())
}

fn finish_tcp_connect(sock: &InetSocket, open: super::tcp_lifecycle::TcpOpen,
                      nonblock: bool) -> Result<(), NetError> {
    sock.set_conn_state(super::connect_state::SS_CONNECTING);
    let opened = if open.entry().is_none() {
        super::fastopen_result::Opened::Deferred
    } else { super::fastopen_result::Opened::Started };
    match super::fastopen_result::connect_result(opened, nonblock) {
        super::fastopen_result::ConnectResult::Return => Ok(()),
        super::fastopen_result::ConnectResult::Einprogress => Err(NetError::Einprogress),
        super::fastopen_result::ConnectResult::Wait =>
            super::tcp_connect_wait::connect_wait_established(sock, open.entry().unwrap(),
                NetError::Einprogress),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_link_local_tcp_scope_becomes_bound_device() {
        let _domain = crate::hosted_fixture::init_net_domain();
        let stack = crate::global_stack();
        let (iface, _) = stack.register_loopback();
        let sock = InetSocket::new_tcp6();
        let link_local = crate::Ipv6Addr([0xfe, 0x80, 0, 0, 0, 0, 0, 0,
                                         0, 0, 0, 0, 0, 0, 0, 1]);

        apply_tcp6_scope(&sock, link_local, iface.raw()).unwrap();

        assert_eq!(sock.opts.base.bound_ifindex.load(
            core::sync::atomic::Ordering::Acquire), iface.raw());
    }
}
