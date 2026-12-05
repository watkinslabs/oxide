// AF_UNIX socket primitives for kernel networking and hosted builds.
//
// Module manifest:
// - types.rs     : shared public types (`UnixEnd`, `EndCred`, `PeerCred`).
// - events.rs    : helper wake-notification routines for epoll/read waiters.
// - stream.rs    : stream socketpair implementation (`UnixPair`).
// - msg_pair.rs  : seqpacket/datagram socketpair implementation (`UnixMsgPair`).
// - dgram.rs     : bound AF_UNIX datagram queue implementation (`UnixDgramQueue`).
// - listener.rs  : listener state, shutdown, accept queue, and waiters.
// - registry.rs  : path registry for listeners and datagram queues.
// - gc.rs        : serialized SCM_RIGHTS cycle collection.
// - writable.rs  : `unix_writable` / peer-backlog write-readiness predicates.
// - gc_test_support.rs: deterministic hosted collector schedules.
// - test_support.rs: canonical hosted AF_UNIX fixture serialization.
// - tests.rs     : unit tests for the AF_UNIX data paths.

extern crate alloc;

pub mod events;
pub mod types;
pub mod stream;
pub mod msg_cred;
pub mod msg_pair;
pub mod dgram;
pub mod listener;
pub mod registry;
pub mod gc;
pub mod writable;
#[cfg(test)]
pub(crate) mod gc_test_support;
#[cfg(test)]
pub(crate) mod test_support;

// Ungated: the wakes must be reachable from the hosted suite, or no test can
// ever prove they fire (their internal broadcast is the only kernel-only bit).
pub(crate) use events::{wake_msgpair_peer_subs, wake_peer_subs};
pub use events::implicit_cred_needed;

pub use types::{EndCred, PeerCred, UnixEnd};

pub use stream::{stream_recv_continues, UnixPair, UnixRing, UnixStreamError, UnixStreamSendError};
pub use stream::{at_mark as oob_at_mark, OobStep};
pub use msg_cred::MsgCred;
pub use msg_pair::{UnixMsg, UnixMsgError, UnixMsgKind, UnixMsgPair, UnixMsgRing, UnixMsgSendError};
pub use dgram::{DgramPeer, UnixDgram, UnixDgramQueue};
pub use listener::{UnixAddr, UnixAddrKey, UnixConnectError, UnixListener};
pub use writable::{dgram_may_send, dgram_peer_writable, dgram_symmetric_pair, unix_writable};
pub use registry::{unix_path_display, unix_path_is_abstract, UnixRegistry};
pub use gc::{classify_files, collect as collect_scm_rights, inflight_rights, register_file, transfer_guard, GcLink, GcNode, GcPin, GcRights, GcTransferGuard};
#[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
pub use gc::bind_file;

#[cfg(test)]
mod tests;
