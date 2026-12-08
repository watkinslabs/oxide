// Kernel-side AF_INET/UNIX wrapper around `crate::NetStack`.
//
// Module manifest:
// - globals: process-global stack, loopback drain, ephemeral ports.
// - types: socket kind/state structs and constructors.
// - packet: AF_PACKET observation registry, metadata, filtering, and queues.
// - packet_metadata: AF_PACKET driver metadata and ancillary ABI values.
// - packet_options: AF_PACKET option state and work functions.
// - packet_virtio: AF_PACKET virtio header validation and software offload.
// - packet_queue: AF_PACKET byte pressure, queue accounting, and statistics.
// - packet_membership: AF_PACKET device-filter ownership and teardown.
// - packet_fanout: namespace-scoped AF_PACKET fanout groups and selection.
// - packet_ring: AF_PACKET shared ring layout, memory, mmap pins, and teardown.
// - packet_ring_v12: TPACKET V1/V2 receive publication and userspace ownership.
// - packet_ring_v3: TPACKET V3 block publication, retirement, and freeze state.
// - packet_tx: canonical AF_PACKET link-layer transmit work.
// - packet_ring_tx: TPACKET V1/V2/V3 transmit consumption and ownership.
// - construct: family constructors and namespace-owner snapshots.
// - oob_notify: shared urgent-arrival owner notification (AF_UNIX and TCP).
// - oob_class: per-kind `recv(MSG_OOB)` and `SIOCATMARK` answers.
// - inode: VFS inode wrapper and file operations bridge.
// - io: socket read/write/poll methods.
// - write_more_policy: splice/sendfile MORE-DATA hint's cork decision (ungated, hosted-testable).
// - udp: datagram receive/send helpers and iface source hook.
// - raw_bind: raw IPv4/IPv6 bind lifecycle serialization.
// - unix: AF_UNIX connect lifecycle and backlog waiting.
// - shutdown: protocol-owned shutdown transitions.
// - lifecycle: endpoint errors, filters, device binding, and autobind.
// - tcp_lifecycle: TCP bind, listen, and active-open reservation transitions.
// - bind_admission: canonical security admission for bind side effects.
// - connect_security: canonical generic connect security admission token.
// - admission: canonical listen and accept security admission tokens.
// - bind_policy: IP bind-port option snapshot shared by UDP and TCP.
// - tcp_ip_options: TCP-entry ownership handoff for sticky IPv4 options.
// - fastopen_result: TCP Fast Open connect and write result policy.
// - accept_finalize: accepted-child copy-out completion and failure release.
// - accept_admit: protocol accept-operation and state refusal ladder.
// - connect_admission: lifecycle-locked INET connect preflight and commit.
// - connect_state: socket-level connect state, the stream connect ladder, bind locks.
// - connect_dest: the peer an unspecified datagram connect destination names.
// - tcp_disconnect: return a TCP socket to CLOSE, keeping only bind-locked names.
// - legacy_ioctl: protocol-owned terminal results for legacy socket ioctls.
// - ops: bind/connect/listen/accept lifecycle work functions.
// - send: protocol send dispatch and per-socket defaults.
use alloc::sync::Arc;
use alloc::vec::Vec;
use crate::{NetStack, LoopbackDev, Ipv4Addr, NetIfaceId, NetError};
use crate::stack::{TcpEntry, TcpListenEntry};
use sync::{Spinlock, Socket as SockLockClass};
#[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
use crate::sock_opts::{apply_tcp_keepalive_opts, inherit_tcp_keepalive_opts, inherit_tcp_oobinline,
    record_accepted_header};
pub use crate::sock_opts::SenderCreds;
pub use crate::sock_clock::compute_deadline_ns;

mod globals;
mod types;
mod packet;
mod packet_proc;
mod packet_metadata;
mod packet_options;
mod packet_virtio;
mod packet_queue;
mod packet_membership;
mod packet_fanout;
mod packet_ring;
mod packet_ring_v12;
mod packet_ring_v3;
mod packet_tx;
mod packet_ring_tx;
mod construct;
pub mod oob_notify;
pub mod oob_class;
pub mod iface;
#[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
mod inode;
#[cfg(target_os = "oxide-kernel")]
mod io;
mod write_more_policy;
#[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
mod udp;
#[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
mod raw;
#[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
mod unix;
#[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
mod shutdown;
#[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
mod lifecycle;
#[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
mod raw_bind;
mod bind_admission;
#[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
pub mod sockarray;
pub mod nonlocal;
mod connect_security;
mod admission;
mod bind_policy;
mod tcp_ip_options;
pub(crate) mod v6_source;
mod fastopen_result;
mod accept_finalize;
mod accept_admit;
mod txmeta;
pub use txmeta::{sock_mark, sock_priority, tx_meta};
pub mod tx_tstamp;
#[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
mod connect_admission;
pub mod connect_state;
pub mod connect_dest;
mod tcp_disconnect;
// The blocking active-open wait: park until the handshake settles.
pub(crate) mod tcp_connect_wait;
mod tcp_rcvbuf;
mod legacy_ioctl;
pub mod tcp_fastopen;
#[cfg(target_os = "oxide-kernel")]
pub mod send_fastopen;
#[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
pub(crate) mod tcp_lifecycle;
#[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
mod ops;
#[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
mod send;
#[cfg(test)]
mod unix_connect_tests;
#[cfg(test)]
mod tcp_connect_wait_tests;
#[cfg(test)]
mod tcp_connect_state_tests;
#[cfg(test)]
mod ops_tests;
#[cfg(test)]
mod packet_tests;
#[cfg(test)]
mod packet_membership_tests;
#[cfg(test)]
mod packet_fanout_tests;
#[cfg(test)]
mod packet_ring_tests;
#[cfg(test)]
mod packet_ring_test_support;
#[cfg(test)]
mod packet_ring_v12_tests;
#[cfg(test)]
mod packet_ring_v3_tests;
#[cfg(test)]
mod packet_ring_tx_tests;
#[cfg(test)]
mod packet_policy_tx_tests;
#[cfg(test)]
mod packet_receive_effects_tests;
#[cfg(test)]
mod shutdown_tests;
#[cfg(test)]
mod types_tests;
#[cfg(test)]
mod send_tests;
#[cfg(test)]
mod udp_refused_tests;

pub use globals::*;
pub use types::*;
pub use packet::*;
pub use packet_proc::*;
pub use packet_metadata::*;
pub use packet_options::*;
pub use packet_queue::*;
pub use packet_membership::*;
pub use packet_fanout::*;
pub use packet_ring::*;
pub(crate) use packet_ring_v12::*;
pub(crate) use packet_ring_v3::*;
pub use packet_tx::*;
pub(crate) use packet_ring_tx::*;  // only `pub(crate)` free items live there
pub use iface::*;
pub use bind_admission::{admit_bind, BindAdmission};
pub use nonlocal::permission as nonlocal_permission;
pub use connect_security::{admit_connect, ConnectAdmission};
pub use admission::{admit_accept, admit_listen, AcceptAdmission, ListenAdmission};
pub use bind_policy::{BindPortPolicy, bind_port_policy};
pub use accept_finalize::{Accepted, complete_accepted};
pub use accept_admit::{AcceptShape, AcceptAdmit, admit_accept_shape, accept_ladder};
#[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
pub use connect_admission::{
    preflight_connect, preflight_connect_admitted, ConnectTransaction,
};
pub use legacy_ioctl::legacy_ioctl_errno;
#[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
pub use inode::*;
#[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
pub use udp::*;
#[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
pub(crate) use raw_bind::*;
#[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
pub use shutdown::*;
#[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
pub use ops::*;
#[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
pub use send::*;
#[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
pub use crate::sock_io::{recvfrom, recvfrom_opts, Received, RecvOptions};
