// 041 socket — one syscall, one file (docs/53 §0). Moved verbatim from net.rs.
#![cfg(target_os = "oxide-kernel")]
use alloc::sync::Arc;
use syscall::SyscallArgs;
use syscall::errno::Errno;
use vfs::{File, OpenFlags};
use net::sock::InetSocket;
use net::socket_args::{
    create_identity, is_ping_protocol, AF_INET, AF_INET6, AF_NETLINK, AF_PACKET, AF_UNIX,
    AF_VSOCK, SOCK_DGRAM, SOCK_RAW, SOCK_SEQPACKET, SOCK_STREAM,
};

/// Linux's `security_socket_post_create` has assigned the concrete socket SID
/// before the descriptor becomes visible. Apply the corresponding create
/// permission to that actual object, rather than leaving the preflight's
/// metadata-only decision as the only hook. # C: O(1)
pub(crate) fn admit_created_socket(inode: &vfs::InodeRef) -> Result<(), i64> {
    if let Some(sock) = crate::net_common::inode_as_inet_socket(inode) {
        let object = net::socket_security::inet(&sock);
        return net::security_admission::check_socket(object.namespace, object.family,
            security::network::Operation::Create, object.target_sid, object.target_class)
            .map_err(|e| -(crate::net_errno::errno_from_neterr(e) as i64));
    }
    if let Ok(sock) = inode.i_private().clone().downcast::<::netlink::NetlinkSocket>() {
        return net::security_admission::check_socket(
            net::net_ns::namespace_id(&sock.net_ns), net::socket_args::AF_NETLINK_WIRE,
            security::network::Operation::Create,
            sock.security_sid.load(core::sync::atomic::Ordering::Acquire),
            sock.security_class())
            .map_err(|e| -(crate::net_errno::errno_from_neterr(e) as i64));
    }
    if let Some(sock) = crate::net_common::inode_as_vsock(inode) {
        return net::security_admission::check_socket(sock.net_ns(),
            net::socket_args::AF_VSOCK as u16, security::network::Operation::Create,
            sock.security_label(), sock.security_class())
            .map_err(|e| -(crate::net_errno::errno_from_neterr(e) as i64));
    }
    Ok(())
}

/// `socket(domain, type, protocol)` slot 41. # C: O(1)
pub fn sys_socket(args: &SyscallArgs) -> i64 {
    let cur = match sched::live::current() {
        Some(c) => c, None => return -(Errno::Ebadf.as_i32() as i64),
    };
    let (file, cloexec) = match create_socket_file(cur, args.a0 as u32, args.a1 as u32, args.a2 as u32) {
        Ok(created) => created,
        Err(error) => return error,
    };
    // SAFETY: running task on this CPU; sole reader of fd_table slot.
    let fdt = match unsafe { cur.fd_table_ref() } {
        Some(t) => t.clone(), None => return -(Errno::Ebadf.as_i32() as i64),
    };
    match crate::socket_fd::install(&fdt, file, cur.nofile_soft(), cloexec) {
        Ok(fd) => fd as i64,
        Err(e) => -(e as i64),
    }
}

/// Create one socket open description for `cur`: the work of `socket(2)`
/// short of the descriptor install. Returns the file and whether the type
/// word asked for close-on-exec. # C: O(1)
pub(crate) fn create_socket_file(cur: &sched::Task, domain: u32, raw: u32, proto: u32) -> Result<(vfs::FileRef, bool), i64> {
    let identity = match create_identity(domain, raw) {
        Ok(identity) => identity,
        Err(e) => return Err(-(e.as_i32() as i64)),
    };
    let net_namespace = match cur.network_namespace_snapshot() {
        Some(namespace) => namespace,
        None => return Err(-(Errno::Esrch.as_i32() as i64)),
    };
    let opener_user_ns = match cur.namespace_owner(namespace_identity::NamespaceKind::User) {
        Some(namespace) => namespace,
        None => return Err(-(Errno::Esrch.as_i32() as i64)),
    };
    let opener_caps = cur.security.creds.cap_effective.load(core::sync::atomic::Ordering::Acquire);
    let env = net::socket_create::CreateEnv {
        namespace: net_namespace.id().as_u64(),
        has_net_raw: nscg::has_net_raw_for(cur, &net_namespace),
        vsock_dgram_ready: net::vsock::driver_up(),
        vsock_seqpacket_ready: net::vsock::driver_supports_seqpacket(),
    };
    let admitted = || {
        let egid = cur.security.creds.egid.load(core::sync::atomic::Ordering::Acquire);
        let groups = cur.security.creds.group_list();
        let supplementary: &[u32] = groups.as_ref().map_or(&[], |list| &list[..]);
        net::ping::admits(&net_namespace, net::ping::CallerGroups { egid, supplementary })
    };
    let spec = match net::socket_create::plan_identity(identity, proto, env, admitted) {
        Ok(s) => s,
        Err(e) => return Err(-(e.as_i32() as i64)),
    };
    let inode: vfs::InodeRef = if spec.family == net::socket_args::AF_BLUETOOTH {
        // The family's own admission already ran inside `plan`; this only
        // builds the object it named. Only the raw controller protocol has a
        // socket object today — the other three are refused by the family's
        // create operation until their lanes land, and refusing here rather
        // than handing back a socket that carries nothing is the honest
        // failure.
        match bluetooth::sock::plan_create(spec.protocol, spec.typ, env.has_net_raw) {
            Ok(bluetooth::sock::BtSocket::Hci) => bluetooth::sock::make_hci_socket_inode(
                Arc::new(bluetooth::sock::HciSocketFile::new())),
            Ok(_) => return Err(-(Errno::Eprotonosupport.as_i32() as i64)),
            Err(e) => return Err(-(e.as_i32() as i64)),
        }
    } else if spec.family == AF_VSOCK {
        net::vsock_socket::make_vsock_socket_inode(Arc::new(
            net::vsock_socket::VsockSocket::new_type_in(spec.typ, net_namespace.clone())))
    } else if spec.family == AF_NETLINK {
        if !::netlink::protocol_registered(spec.protocol) {
            return Err(-(Errno::Eprotonosupport.as_i32() as i64));
        }
        let nl_proto = spec.protocol as u16;
        let sock = Arc::new(::netlink::NetlinkSocket::new_with_cred(nl_proto, &net_namespace,
            opener_user_ns.pin(), opener_caps));
        // udev/systemd-udevd: a NETLINK_KOBJECT_UEVENT socket subscribes
        // to broadcast device uevents.
        if nl_proto == ::netlink::proto::NETLINK_KOBJECT_UEVENT {
            ::netlink::register_uevent_listener(&sock);
        }
        // NETLINK_ROUTE sockets receive rtnl multicast (RTM_NEW*/DEL*)
        // once subscribed via bind nl_groups / NETLINK_ADD_MEMBERSHIP.
        if nl_proto == ::netlink::proto::NETLINK_ROUTE {
            ::netlink::register_rtnl_listener(&sock);
        }
        // NETLINK_NETFILTER sockets receive NFLOG packet notifications once
        // they subscribe to the selected logger group.
        if nl_proto == ::netlink::proto::NETLINK_NETFILTER {
            ::netlink::register_netfilter_listener(&sock);
        }
        // NETLINK_GENERIC sockets receive genetlink family multicast (nlctrl
        // family events, VFS_DQUOT quota warnings) once subscribed to a group.
        if nl_proto == ::netlink::proto::NETLINK_GENERIC {
            ::netlink::genetlink::register_genl_listener(&sock);
        }
        // libselinux's userspace AVC subscribes SELNLGRP_AVC on a
        // NETLINK_SELINUX socket to learn that the enforcement mode changed or
        // a policy was loaded, and flushes its cached decisions when it does.
        if nl_proto == ::netlink::proto::NETLINK_SELINUX {
            ::netlink::register_selinux_listener(&sock);
        }
        ::netlink::make_netlink_socket_inode(sock)
    } else {
        let inet = match (spec.family, spec.typ) {
            (AF_INET,  SOCK_DGRAM) if is_ping_protocol(AF_INET, spec.protocol) =>
                InetSocket::new_ping4_in(net_namespace.clone()),
            (AF_INET6, SOCK_DGRAM) if is_ping_protocol(AF_INET6, spec.protocol) =>
                InetSocket::new_ping6_in(net_namespace.clone()),
            (AF_INET,  SOCK_DGRAM)  => InetSocket::new_udp_in(net_namespace.clone()),
            (AF_INET,  SOCK_STREAM) => InetSocket::new_tcp_in(net_namespace.clone()),
            (AF_INET,  SOCK_RAW)    => InetSocket::new_raw4_in(spec.protocol as u8, net_namespace.clone()),
            (AF_INET6, SOCK_DGRAM)  => InetSocket::new_udp6_in(net_namespace.clone()),
            (AF_INET6, SOCK_STREAM) => InetSocket::new_tcp6_in(net_namespace.clone()),
            (AF_INET6, SOCK_RAW)    => InetSocket::new_raw6_in(spec.protocol as u8, net_namespace.clone()),
            (AF_UNIX, SOCK_STREAM) => InetSocket::new_unix_in(net_namespace.clone()),
            // Linux `unix_create` rewrites `sock->type = SOCK_DGRAM` and falls
            // through, so SOCK_RAW reports the datagram personality to SO_TYPE.
            (AF_UNIX, SOCK_RAW) | (AF_UNIX, SOCK_DGRAM) =>
                InetSocket::new_unix_dgram_in(net_namespace.clone()),
            // systemd uses path-bound AF_UNIX SOCK_SEQPACKET control sockets.
            // The existing Unix listener path is byte-stream internally, but
            // accepting the type is enough for bind/listen/epoll readiness.
            (AF_UNIX, SOCK_SEQPACKET) => {
                // SOCK_SEQPACKET is byte-ring-backed internally, but it MUST
                // report SO_TYPE=SOCK_SEQPACKET: systemd-udevd's listen_fds()
                // does sd_is_socket(fd, AF_UNIX, SOCK_SEQPACKET) on its
                // inherited control socket and returns -EINVAL on mismatch.
                let s = InetSocket::new_unix_in(net_namespace.clone());
                s.opts.so_type.store(SOCK_SEQPACKET as u8, core::sync::atomic::Ordering::Release);
                s
            }
            (AF_PACKET, _) => {
                // F131: proto is htons(ETH_P_*); store host-order.
                let proto_be = (proto & 0xFFFF) as u16;
                InetSocket::new_packet_in(proto_be.swap_bytes(), spec.typ as u8,
                    net_namespace.clone())
            }
            (AF_INET, _) | (AF_INET6, _) | (AF_UNIX, _) => return Err(-(Errno::Esocktnosupport.as_i32() as i64)),
            _ => return Err(-(Errno::Eafnosupport.as_i32() as i64)),
        };
        let inet = Arc::new(inet);
        if spec.family == AF_PACKET { net::sock::register_packet(&inet); }
        net::sock::make_inet_socket_inode(inet)
    };
    if let Err(error) = admit_created_socket(&inode) { return Err(error); }
    let dentry = vfs::dcache::d_alloc_pseudo("socket", Arc::clone(&inode), &crate::anon_dname::SOCKET_OPS);
    // F198: sockets are RW by spec — File::write needs O_RDWR.
    let mut fl = OpenFlags::O_RDWR;
    if spec.nonblock { fl |= OpenFlags::O_NONBLOCK; }
    let file_cred = match crate::pathresolve::file_cred_for(&cur) {
        Some(cred) => cred, None => return Err(-(Errno::Esrch.as_i32() as i64)),
    };
    let file = File::new_anonymous(inode, dentry, fl, file_cred);
    if let Some(sock) = crate::net_common::inode_as_inet_socket(file.inode()) {
        net::bind_file(&file, &sock);
    }
    Ok((file, spec.cloexec))
}
