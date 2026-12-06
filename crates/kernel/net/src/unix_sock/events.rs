use super::{UnixEnd, UnixMsgPair, UnixPair};

fn wants_sender_identity(socket: &crate::sock::InetSocket) -> bool {
    socket.opts.base.passcred.on()
        || socket.opts.base.generic.flag(crate::sock_opts::sol_socket::flag::SCM_PIDFD)
}

/// Whether an ordinary stream send must pin its sender identity. Linux adds
/// implicit credentials only when either endpoint requests credentials/pidfd,
/// when the destination has no userspace socket owner, or when the security
/// layer needs a per-message context. The peer is resolved through the same
/// canonical file owner used for wakeups, never through a mirrored option bit.
/// # C: O(1)
pub fn implicit_cred_needed(pair: &UnixPair, end: UnixEnd,
    sender: &crate::sock::InetSocket) -> bool
{ implicit_cred_needed_inner(pair, end, sender) }

fn implicit_cred_needed_inner(pair: &UnixPair, end: UnixEnd,
    sender: &crate::sock::InetSocket) -> bool
{
    if wants_sender_identity(sender) || security::network::message_security_active() {
        return true;
    }
    let peer = match end { UnixEnd::A => UnixEnd::B, UnixEnd::B => UnixEnd::A };
    let Some(socket) = pair.gc_node(peer).owner_socket() else { return true };
    wants_sender_identity(&socket)
}

/// Wake the PEER end's epoll subscribers -- the end whose `read` would now
/// succeed. When `end == A` we just wrote to a_to_b (peer = B), and vice versa.
///
/// The typed socket and file are published together when the peer's receive
/// queue is bound. That single association is also the SCM-GC root, so a
/// connect/listen transition cannot update collection ownership while leaving
/// wake ownership stale. The socket owns the exact subscriber list epoll links.
///
/// No bound file means no epoll interest can exist on that end (an interest
/// needs an fd, an fd needs the file), and an interest ADDed after this wake
/// re-checks readiness once it has subscribed -- so there is nothing to miss.
pub(crate) fn wake_peer_subs(pair: &UnixPair, end: UnixEnd, events: u32) {
    let peer = match end { UnixEnd::A => UnixEnd::B, UnixEnd::B => UnixEnd::A };
    if let Some(socket) = pair.gc_node(peer).owner_socket() {
        socket.poll_subs.notify_mask(events);
    }
}

/// Msgpair sibling of `wake_peer_subs`, with the same single-source contract.
pub(crate) fn wake_msgpair_peer_subs(pair: &UnixMsgPair, end: UnixEnd, events: u32) {
    let peer = match end { UnixEnd::A => UnixEnd::B, UnixEnd::B => UnixEnd::A };
    if let Some(socket) = pair.gc_node(peer).owner_socket() {
        socket.poll_subs.notify_mask(events);
    }
}
