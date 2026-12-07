use super::*;
use crate::UdpRxQueue;

/// Per-AF_INET-socket variant.
pub enum SockKind {
    Raw4(Arc<crate::raw4::Raw4Endpoint>),
    Raw6(Arc<crate::raw6::Raw6Endpoint>),
    /// SOCK_DGRAM — bound port managed via NetStack's UDP map.
    Udp,
    /// SOCK_STREAM after `socket()` but before `listen()`/`connect()`/
    /// `accept()`. Discriminates a fresh TCP socket from a fresh UDP
    /// one so `connect()` routes through `tcp_connect` instead of the
    /// UDP "store peer + Ok" short-circuit at line ~572.
    TcpInit,
    /// AF_UNIX SOCK_STREAM/SOCK_SEQPACKET immediately after `socket(2)`.
    /// Linux `unix_create1()` gives the socket a receive-queue identity before
    /// bind, listen, or connect. The local endpoint stays stable when connect
    /// publishes its peer, so the file/SCM binding never has to be relabeled.
    UnixUnbound(Arc<crate::UnixPair>, crate::UnixEnd),
    /// SOCK_STREAM, after `listen()`. Holds the listener handle.
    TcpListener(Arc<TcpListenEntry>),
    /// SOCK_STREAM, after `connect()` or `accept()`.
    TcpConn(Arc<TcpEntry>),
    /// AF_UNIX SOCK_STREAM — both ends share an `UnixPair`; the
    /// `UnixEnd` tags this fd as the A or B side.
    Unix(Arc<crate::UnixPair>, crate::UnixEnd),
    /// AF_UNIX path-bound listener. `accept` pops a queued pair.
    UnixListener(Arc<crate::UnixListener>),
    /// AF_UNIX SOCK_DGRAM (F120 / `24§9`). Per-socket message
    /// queue; sendto/recvfrom push/pop here. Real per-message SCM
    /// metadata (sender creds, fd array) rides F121.
    UnixDgram(Arc<crate::UnixDgramQueue>),
    /// AF_UNIX SOCK_SEQPACKET / SOCK_DGRAM on a socketpair —
    /// bidirectional msg-boundary-preserving pair. F125.
    UnixMsgPair(Arc<crate::UnixMsgPair>, crate::UnixEnd),
    /// F131: AF_PACKET / PF_PACKET SOCK_RAW. dhcpcd uses this to
    /// send the DHCPDISCOVER L2 frame before it has an IPv4 address.
    /// `ifindex == 0` means unbound. Receive accepts every interface
    /// in the captured namespace; send requires a destination interface.
    Packet {
        ifindex:  core::sync::atomic::AtomicU32,
        protocol: core::sync::atomic::AtomicU16,
        /// F146: sock_type — SOCK_RAW (3) caller sends full L2 frame
        /// (xmit_raw); SOCK_DGRAM (2) caller sends L3 payload and the
        /// kernel prepends the ethernet header using sll_addr from
        /// sendto's destination sockaddr_ll. A SOCK_DGRAM DHCP client
        /// uses this path; dhcpcd 10.3.2 opens SOCK_RAW.
        sock_type: core::sync::atomic::AtomicU8,
        options: PacketOptions,
        /// Pending RX frames.
        rx: sync::Spinlock<PacketRxQueue, SockLockClass>,
    },
}

/// Process-global AF_UNIX path registry.
pub static UNIX_REGISTRY: crate::UnixRegistry = crate::UnixRegistry::new();

/// Socket state shared by NET_RX and process context. Disabling local network
/// bottom halves prevents receive processing from interrupting a holder and
/// spinning on the same CPU. # C: O(contention)
pub struct SockBhLock<T>(Spinlock<T, SockLockClass>);

impl<T> SockBhLock<T> {
    /// Build one bottom-half-safe socket-state lock. # C: O(1)
    pub const fn new(value: T) -> Self { Self(Spinlock::new(value)) }

    /// Exclude NET_RX while shared socket state is held. # C: O(contention)
    pub fn lock(&self) -> sync::LockBhGuard<'_, T, SockLockClass, sched::bh::SchedBh> {
        self.0.lock_bh::<sched::bh::SchedBh>()
    }
}

/// A `connect` that committed its destination without sending a SYN.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct DeferredConnect {
    pub local_ip: crate::addr::IpAddr,
    pub remote_ip: crate::addr::IpAddr,
    pub remote_port: u16,
}

/// AF_INET/AF_INET6 socket VFS state.
pub struct InetSocket {
    pub family:     core::sync::atomic::AtomicU16,
    pub local_port: Spinlock<Option<u16>, SockLockClass>,
    pub local_ip:   Spinlock<Ipv4Addr, SockLockClass>,
    pub peer:       Arc<Spinlock<Option<(Ipv4Addr, u16)>, SockLockClass>>,
    /// Exact socket-owned UDP endpoints; registry lookup never identifies ownership.
    pub udp4:       Spinlock<Option<Arc<UdpRxQueue>>, SockLockClass>,
    pub udp6:       Spinlock<Option<Arc<crate::stack_ipv6::Udp6RxQueue>>, SockLockClass>,
    /// Exact socket-owned TCP local reservation, retained across state transitions.
    pub tcp_bind:   Spinlock<Option<Arc<crate::stack::TcpBindReservation>>, SockLockClass>,
    /// Socket-owned filter exists before bind and is shared with its endpoint.
    pub bpf_filter: Arc<crate::bpf_filter::SocketFilter>,
    /// Linux `sk_reuseport_cb`: the SO_REUSEPORT group this socket joined.
    /// Group membership is held weakly through this cell, so dropping the
    /// socket removes it from the group.
    pub reuseport_group: crate::reuseport::ReuseportSlot,
    pub mcast: Arc<crate::mcast_filter::SocketMcast>,
    /// IPv6 anycast addresses this socket acquired.  This is deliberately
    /// independent from multicast filtering and MLD state.
    pub anycast: Arc<crate::sock_anycast::SocketAnycast>,
    pub(crate) packet_memberships: crate::sock::PacketMemberships,
    pub(crate) packet_fanout: Spinlock<Option<Arc<PacketFanoutMember>>, SockLockClass>,
    pub(crate) packet_rings: SockBhLock<PacketRings>,
    pub(crate) packet_tx: PacketTxGate,
    pub kind:       SockBhLock<SockKind>,
    pub opts: SockOpts,
    /// Canonical Linux `sk_err`, shared with the active transport owner.
    pub error: Arc<crate::SocketError>,
    /// F166: SHUT_RD/RDWR latch — subsequent read returns Ok(0).
    pub read_shut: core::sync::atomic::AtomicBool,
    /// Generic send-half shutdown for connected datagram/TCP sockets.
    pub write_shut: core::sync::atomic::AtomicBool,
    /// Final open-file-description release has run.
    pub released: core::sync::atomic::AtomicBool,
    /// Multicast mutation admission: high bit closes, low bits count active calls.
    pub(crate) mcast_ops: crate::mcast_filter::SocketMcastGate,
    /// F180a: AF_INET6 address slots; IPv4 uses local_ip / peer.
    pub local_ip6: Spinlock<crate::Ipv6Addr, SockLockClass>,
    pub peer6:     Arc<Spinlock<Option<(crate::Ipv6Addr, u16)>, SockLockClass>>,
    pub peer6_scope: core::sync::atomic::AtomicU32,
    /// `TCP_FASTOPEN_CONNECT` deferred this socket's handshake. The
    /// destination is already committed — `getpeername` reports it — but no
    /// SYN has gone out: it waits for the write that will supply the payload
    /// to put in it. Holds the addresses that write opens with.
    pub fastopen_deferred: Spinlock<Option<DeferredConnect>, SockLockClass>,
    /// Linux `socket.state` (`connect_state::SS_*`): what the last `connect`
    /// reported, independent of the transport state.
    pub(crate) conn_state: core::sync::atomic::AtomicU8,
    /// Linux `sk_userlocks` bind bits (`connect_state::BIND_*_LOCK`).
    pub(crate) user_locks: core::sync::atomic::AtomicU8,
    pub recv_waiters: crate::sock_wait::SockWaitQueue,
    /// Calls waiting to connect this socket, independent of target listener.
    pub connect_waiters: crate::sock_wait::SockWaitQueue,
    /// F181: per-fd epoll subscribers.
    pub poll_subs: Arc<vfs::PollSubscribers>,
    /// Immutable creation identity shared with every asynchronous transport owner.
    pub owner: Arc<crate::SocketOwner>,
    /// Security class fixed when the socket is created. Protocol state may move
    /// through unbound/listening/connected kinds, but its LSM object class does
    /// not; retaining it avoids rediscovering immutable identity under `kind`.
    pub(crate) security_class: security::network::SocketClass,
    /// Linux `sk_stamp`: timestamp of the most recently delivered receive
    /// record. `SOCKET_TIMESTAMP_UNSET` is the in-kernel representation of Linux's unset
    /// `SK_DEFAULT_STAMP` and is never exposed to userspace.
    pub receive_timestamp_ns: core::sync::atomic::AtomicU64,
    /// Linux `SOCK_TIMESTAMP`: set by `SIOCGSTAMP*` so subsequent receive
    /// handoffs retain their actual timestamp.
    pub receive_timestamp_enabled: core::sync::atomic::AtomicBool,
    /// AF_UNIX stream address reserved by `bind(2)`, independent of whether
    /// this socket later listens or actively connects.
    pub unix_bound: Spinlock<Option<Arc<crate::UnixListener>>, SockLockClass>,
    /// The socket's canonical open-file description.  AF_UNIX policy checks
    /// read its immutable `f_cred`, just as the kernel socket path does.
    pub(crate) file: Spinlock<vfs::WeakFile, SockLockClass>,
    /// The socket's own security label, taken from the creating task when the
    /// socket is created and never changed afterwards.
    ///
    /// Fixed at creation, not read at use: a socket passed to another process
    /// over `SCM_RIGHTS`, or one whose creator later relabelled itself, still
    /// carries the label it was created with — which is the label a peer
    /// recorded when it connected.
    ///
    /// `security::network::NO_LABEL` when nothing labels sockets.
    pub(crate) security_sid: core::sync::atomic::AtomicU32,
}

impl core::ops::Deref for InetSocket {
    type Target = crate::SocketOwner;

    fn deref(&self) -> &Self::Target { &self.owner }
}

impl InetSocket {
    /// Associate the socket with its owning open file description. # C: O(1)
    pub fn set_file(&self, file: &vfs::FileRef) {
        *self.file.lock() = vfs::FileRef::downgrade(file);
        // A TCP connection is notified of urgent arrival from the receive
        // path, which never holds the socket, so the transport entry carries
        // the same description (Linux reaches it as `sk->sk_socket->file`).
        // Published here, by the one bind that owns the association, so the
        // socket and its transport cannot name different descriptions.
        if let SockKind::TcpConn(entry) = &*self.kind.lock() { entry.register_file(file); }
    }

    /// This socket's own security label. # C: O(1)
    pub fn security_label(&self) -> u32 {
        self.security_sid.load(core::sync::atomic::Ordering::Acquire)
    }

    /// Landlock domain in this socket's retained file credentials. # C: O(1)
    pub fn file_domain(&self) -> Option<Arc<landlock::Domain>> {
        self.file.lock().upgrade()?.file_cred().security::<landlock::Domain>()
    }

    /// Record the realtime timestamp attached to one delivered receive record.
    /// # C: O(1)
    pub fn note_receive_timestamp(&self, timestamp_ns: u64) {
        use core::sync::atomic::Ordering;
        if self.receive_timestamp_enabled.load(Ordering::Acquire) {
            self.receive_timestamp_ns.store(timestamp_ns, Ordering::Release);
        } else {
            let _ = self.receive_timestamp_ns.compare_exchange(SOCKET_TIMESTAMP_UNSET, 0,
                Ordering::AcqRel, Ordering::Acquire);
        }
    }

    /// Record a receive handoff using the kernel's canonical realtime clock.
    /// # C: O(1)
    pub fn note_receive_now(&self) {
        // Linux only takes a fresh receive timestamp while timestamping is
        // active. Before that, the first receive changes SK_DEFAULT_STAMP to
        // the zero marker used by SIOCGSTAMP; later receives need not read the
        // clock merely to lose the same compare-exchange again.
        if !self.receive_timestamp_enabled.load(core::sync::atomic::Ordering::Acquire)
            && self.receive_timestamp_ns.load(core::sync::atomic::Ordering::Acquire)
                != SOCKET_TIMESTAMP_UNSET
        {
            return;
        }
        self.note_receive_timestamp(vfs::inode_times::realtime_now_ns());
    }

    /// Return Linux `sk_stamp`, if this socket has delivered a receive record.
    /// # C: O(1)
    pub fn receive_timestamp(&self) -> Option<u64> {
        let timestamp_ns = self.receive_timestamp_ns.load(core::sync::atomic::Ordering::Acquire);
        (timestamp_ns != SOCKET_TIMESTAMP_UNSET).then_some(timestamp_ns)
    }

    /// Enable Linux `SOCK_TIMESTAMP` and read the resulting receive stamp.
    /// A pre-enable receive has Linux's zero marker, which is promoted to the
    /// query-time realtime value by `sock_gettstamp`. # C: O(1)
    pub fn enable_receive_timestamp(&self) -> Option<u64> {
        use core::sync::atomic::Ordering;
        self.receive_timestamp_enabled.store(true, Ordering::Release);
        let stamp = self.receive_timestamp_ns.load(Ordering::Acquire);
        if stamp == 0 {
            let now = vfs::inode_times::realtime_now_ns();
            let _ = self.receive_timestamp_ns.compare_exchange(0, now, Ordering::AcqRel,
                Ordering::Acquire);
        }
        self.receive_timestamp()
    }
}

/// SOL_SOCKET options — Linux `int`-shaped cells. SO_LINGER pair.
pub struct SockOpts {
    /// The generic `struct sock` state every family shares (`sock_base`).
    /// SO_REUSEADDR/PORT, the keepalive/broadcast/urgent-inline switches, the
    /// buffer budgets, both timeouts, SO_PRIORITY, SO_MARK, the timestamp
    /// word, the device binding and the generic flag/scalar area live there,
    /// in exactly one home for every socket family.
    pub base: crate::sock_base::SockBase,
    pub ip_ttl:    core::sync::atomic::AtomicI32,
    pub ip_tos:    core::sync::atomic::AtomicI32,
    pub ip_pktinfo: core::sync::atomic::AtomicI32, pub ip_mcast_ttl: core::sync::atomic::AtomicI32, pub ip_mcast_loop: core::sync::atomic::AtomicI32, pub ip_mcast_ifaddr: core::sync::atomic::AtomicU32, pub ip_mcast_ifindex: core::sync::atomic::AtomicU32,
    /// Type-of-service byte of the packet that opened this connection, which
    /// only IP_PKTOPTIONS publishes. The interface and hop limit it reports
    /// alongside are the multicast fields, which a stream socket's accept
    /// overwrites with the same header's values.
    pub ip_rcv_tos: core::sync::atomic::AtomicI32,
    /// IP_RECVTTL: deliver the received IPv4 header TTL as an IP_TTL cmsg on
    /// recvmsg (systemd-resolved LLMNR/mDNS hop check). IP_MTU_DISCOVER is
    /// shared with the bound UDP endpoint because ICMP owns PMTU error input.
    pub ip_recvttl: core::sync::atomic::AtomicI32,
    pub ip_mtu_discover: Arc<core::sync::atomic::AtomicI32>,
    pub ipv6_v6only: Arc<core::sync::atomic::AtomicI32>,
    /// Canonical `IPV6_MTU_DISCOVER` mode used by IPv6 transmit policy.
    pub ipv6_mtu_discover: Arc<core::sync::atomic::AtomicI32>,
    /// IPV6_UNICAST_HOPS / IPV6_MULTICAST_HOPS: outbound hop limit for
    /// unicast / multicast IPv6 datagrams. Linux sentinel `-1` = derive the
    /// per-route/interface default (64 unicast, 1 multicast); an explicit
    /// `0..=255` overrides. avahi sets both to 255 (mDNS RFC 6762 §11).
    pub ipv6_ucast_hops: core::sync::atomic::AtomicI32,
    pub ipv6_mcast_hops: core::sync::atomic::AtomicI32,
    /// IPV6_MULTICAST_LOOP: loop multicast TX back to local members (default 1).
    pub ipv6_mcast_loop: core::sync::atomic::AtomicI32,
    /// IPV6_MULTICAST_IF: outbound multicast interface index (0 = unset).
    pub ipv6_mcast_ifindex: core::sync::atomic::AtomicU32,
    /// IPV6_RECVPKTINFO: deliver IPV6_PKTINFO ancillary (dst addr + ifindex)
    /// on recvmsg. IPV6_RECVHOPLIMIT: deliver IPV6_HOPLIMIT ancillary (the
    /// received hop limit; avahi enforces == 255 for on-link mDNS).
    pub ipv6_recvpktinfo: core::sync::atomic::AtomicI32,
    pub ipv6_recvhoplimit: core::sync::atomic::AtomicI32,
    /// IPV6_TCLASS: sticky outbound traffic class (0..=255). Linux sentinel
    /// `-1` = unset → derive default 0. A per-message cmsg overrides it.
    pub ipv6_tclass: core::sync::atomic::AtomicI32,
    /// IPV6_RECVTCLASS: deliver IPV6_TCLASS ancillary (the received traffic
    /// class) on recvmsg. Twin of IPV6_RECVHOPLIMIT.
    pub ipv6_recvtclass: core::sync::atomic::AtomicI32,
    pub tcp_nodelay: core::sync::atomic::AtomicI32,
    pub tcp_cork: core::sync::atomic::AtomicI32,
    pub tcp_keepidle_s: core::sync::atomic::AtomicI32,
    pub tcp_keepintvl_s: core::sync::atomic::AtomicI32,
    pub tcp_keepcnt: core::sync::atomic::AtomicI32,
    /// SO_TYPE override (Linux `sock->type`) for AF_UNIX sockets whose
    /// `SockKind` doesn't itself encode the requested shape — chiefly a
    /// `SOCK_SEQPACKET` listener, which is byte-ring-backed internally but
    /// MUST report SOCK_SEQPACKET so `sd_is_socket()` socket-activation
    /// checks (systemd-udevd control socket) pass. `0` = derive from kind.
    pub so_type: core::sync::atomic::AtomicU8,
    /// `IP_MINTTL` / `IPV6_MINHOPCOUNT`, shared with the transport entry the
    /// receive path reaches so the option has exactly one home.
    pub min_hop: Arc<crate::min_hop::MinHop>,
    /// `IPPROTO_IP` option state (`sock_opts::sol_ip`), shared with the TCP
    /// transport entry so a connection's sticky option area has one home.
    pub ip: Arc<crate::sock_opts::sol_ip::IpOpts>,
    /// `IPPROTO_IPV6` option state. TCP transport entries retain this same
    /// object, so a post-connect option write reaches the packet builder
    /// without a second socket lookup.
    pub ipv6: Arc<crate::sock_opts::sol_ipv6::Ipv6Opts>,
    /// `IPPROTO_TCP` option state (`sock_opts::sol_tcp`).
    pub tcp: crate::sock_opts::sol_tcp::TcpOpts,
    /// `IPPROTO_UDP` option state (`sock_opts::sol_udp`).
    pub udp: crate::sock_opts::sol_udp::UdpOpts,
}

/// The buffer sizes a TCP socket starts with when its namespace still carries
/// the compiled `net.ipv4.tcp_wmem` / `tcp_rmem` window.
pub const TCP_SNDBUF_DEFAULT: i32 = crate::sysctl::DEFAULT_TCP_WMEM[1] as i32;
pub const TCP_RCVBUF_DEFAULT: i32 = crate::sysctl::DEFAULT_TCP_RMEM[1] as i32;

impl Default for SockOpts {
    fn default() -> Self {
        use core::sync::atomic::*;
        Self {
            base: crate::sock_base::SockBase::default(),
            ip_ttl:      AtomicI32::new(-1),
            ip_tos:      AtomicI32::new(0),
            ip_pktinfo:  AtomicI32::new(0), ip_mcast_ttl: AtomicI32::new(1), ip_mcast_loop: AtomicI32::new(1), ip_mcast_ifaddr: AtomicU32::new(0), ip_mcast_ifindex: AtomicU32::new(0), ip_rcv_tos: AtomicI32::new(0),
            ip_recvttl: AtomicI32::new(0),
            ip_mtu_discover: Arc::new(AtomicI32::new(crate::uapi::IP_PMTUDISC_WANT)),
            ipv6_v6only: Arc::new(AtomicI32::new(0)),
            ipv6_mtu_discover: Arc::new(AtomicI32::new(crate::uapi::IPV6_PMTUDISC_WANT)),
            ipv6_ucast_hops: AtomicI32::new(-1),
            ipv6_mcast_hops: AtomicI32::new(-1),
            ipv6_mcast_loop: AtomicI32::new(1),
            ipv6_mcast_ifindex: AtomicU32::new(0),
            ipv6_recvpktinfo: AtomicI32::new(0),
            ipv6_recvhoplimit: AtomicI32::new(0),
            ipv6_tclass: AtomicI32::new(-1),
            ipv6_recvtclass: AtomicI32::new(0),
            tcp_nodelay: AtomicI32::new(0),
            tcp_cork:    AtomicI32::new(0),
            tcp_keepidle_s: AtomicI32::new(crate::sock_opts::TCP_KEEPIDLE_DEFAULT_S),
            tcp_keepintvl_s: AtomicI32::new(crate::sock_opts::TCP_KEEPINTVL_DEFAULT_S),
            tcp_keepcnt:    AtomicI32::new(crate::sock_opts::TCP_KEEPCNT_DEFAULT),
            so_type: AtomicU8::new(0),
            min_hop: Arc::new(crate::min_hop::MinHop::new()),
            ip: Arc::new(crate::sock_opts::sol_ip::IpOpts::default()),
            ipv6: Arc::new(crate::sock_opts::sol_ipv6::Ipv6Opts::default()),
            tcp: crate::sock_opts::sol_tcp::TcpOpts::default(),
            udp: crate::sock_opts::sol_udp::UdpOpts::default(),
        }
    }
}

pub use crate::socket_args::{AF_INET6_SOCK_WIRE as AF_INET6, AF_INET_SOCK_WIRE as AF_INET,
    AF_PACKET_SOCK_WIRE as AF_PACKET, AF_UNIX_SOCK_WIRE as AF_UNIX};
pub const AF_VSOCK: u16 = crate::socket_args::AF_VSOCK as u16;
/// Internal representation of Linux's unset `SK_DEFAULT_STAMP`.
pub const SOCKET_TIMESTAMP_UNSET: u64 = u64::MAX;
