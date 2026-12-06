use alloc::{collections::VecDeque, sync::Arc, vec::Vec};

use sync::{Socket as UnixLockClass, Spinlock};


use super::super::{EndCred, GcNode, GcRights};

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum UnixStreamError {
    PeerClosed,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum UnixStreamSendError { PeerClosed, WouldBlock }

/// One stream-pair in-kernel: two unidirectional byte queues.
/// F171: per-direction WaitList lets a parked reader (Inode::read)
/// wake precisely when its ring grows.
/// F181a: each end's epoll-subscriber list is registered via
/// `register_end_subs` so write()/close_writer wake only the
/// peer end's subscribers, not every epoll on the box.
pub struct UnixPair {
    pub a_to_b: Spinlock<UnixRing, UnixLockClass>,
    pub b_to_a: Spinlock<UnixRing, UnixLockClass>,
    /// Serializes stream consumers and queue teardown while user memory is
    /// copied. Writers only append under the ring lock, so an owned Vec's
    /// payload allocation remains stable while this gate is held.
    pub(crate) recv_gate: sched::live::Mutex<()>,
    /// Reader of a_to_b (UnixEnd::B's read side) parks here.
    /// Writer (UnixEnd::A's write) wakes it after pushing.
    pub a_to_b_waiters: crate::sock_wait::SockWaitQueue,
    pub b_to_a_waiters: crate::sock_wait::SockWaitQueue,
    pub a_to_b_writers: crate::sock_wait::SockWaitQueue,
    pub b_to_a_writers: crate::sock_wait::SockWaitQueue,
    /// End A's epoll subscribers (the InetSocket on end A). Wakeable
    /// when a_to_b advances? No - end A reads from b_to_a. So this
    /// is woken when end B writes (write(end=B) advances b_to_a).
    /// Canonical endpoint `sk_err`; the bound InetSocket shares this Arc.
    pub(super) error_a: Spinlock<Arc<crate::SocketError>, UnixLockClass>,
    pub(super) error_b: Spinlock<Arc<crate::SocketError>, UnixLockClass>,
    /// Persistent peer-loss state plus reset ordering markers per end.
    pub(super) peer_gone_a: core::sync::atomic::AtomicBool,
    pub(super) peer_gone_b: core::sync::atomic::AtomicBool,
    pub(super) reset_pending_a: core::sync::atomic::AtomicBool,
    pub(super) reset_pending_b: core::sync::atomic::AtomicBool,
    pub(crate) released_a: core::sync::atomic::AtomicBool,
    pub(crate) released_b: core::sync::atomic::AtomicBool,
    /// Peer credentials per end (`SO_PEERCRED`).
    pub cred_a: EndCred,
    pub cred_b: EndCred,
    /// The listener's bound `sun_path` this pair was accept()ed from
    /// (`connect(path)`). It is the LOCAL name of end A (the server-side
    /// accepted socket, which inherits the listener path in Linux) and the
    /// PEER name of end B (the connecting client). `None` for a socketpair /
    /// an unbound listener (abstract-autobind not yet retained). Used by
    /// `getsockname`/`getpeername` to report the real path.
    pub bind_path: Spinlock<Option<Vec<u8>>, UnixLockClass>,
    pub(super) gc_a: GcNode,
    pub(super) gc_b: GcNode,
}

/// One stream write record. Every non-empty write publishes exactly one,
/// including a write with neither credentials nor descriptors, so later
/// receive coalescing never has to reconstruct a boundary from its neighbour.
pub struct StreamRecord {
    pub off: u64,
    pub rights: GcRights,
    pub cred: Option<crate::unix_sock::MsgCred>,
    /// Transferred send payload. `None` only for a borrowed/partial write or
    /// after receive consumed these bytes but still needs the record metadata.
    pub owned: Option<Vec<u8>>,
}

/// One directional byte queue plus one inline metadata record per write.
/// Payload storage stays transferable independently: an imported Vec moves into
/// `owned`, while a borrowed kernel slice is copied into `buf`. `records` is the
/// canonical owner of write boundaries, sender identity and SCM_RIGHTS.
pub struct UnixRing {
    /// Bytes held by `records[].owned`. Owned records precede the compatibility
    /// buffer because an owned write falls back while `buf` is non-empty.
    pub owned_len: usize,
    pub buf: VecDeque<u8>,
    pub closed_writer: bool,
    pub reader_shutdown: bool,
    /// Total bytes ever pushed into `buf` (monotonic; drains don't lower it).
    pub produced: u64,
    /// Total bytes ever drained from `buf` (monotonic).
    pub consumed: u64,
    /// Every non-empty write, FIFO / ascending by absolute byte offset.
    pub records: VecDeque<StreamRecord>,
    /// Absolute stream offset of the one out-of-band byte still awaiting a
    /// `recv(MSG_OOB)`. A second out-of-band send while this one is unread
    /// replaces it, demoting the earlier byte to ordinary in-band data.
    pub oob: Option<u64>,
    /// Ascending absolute offsets of out-of-band bytes already delivered
    /// through `recv(MSG_OOB)`. The byte stays queued and carries no data; all
    /// it still does is bound a receive. See `stream::oob`.
    pub oob_marks: VecDeque<u64>,
}

impl UnixRing {
    /// # C: O(1)
    pub(super) fn new() -> Self {
        Self {
            owned_len: 0,
            buf: VecDeque::new(),
            closed_writer: false,
            reader_shutdown: false,
            produced: 0,
            consumed: 0,
            records: VecDeque::new(),
            oob: None,
            oob_marks: VecDeque::new(),
        }
    }

    /// Bytes a receive may still take. A spent out-of-band record occupies a
    /// queue slot but delivers nothing, so `SIOCINQ`/`FIONREAD` and every
    /// other queued-byte report discount it. # C: O(1)
    pub fn queued_len(&self) -> usize { self.owned_len + self.buf.len() }

    /// Bytes a receive may still take after the spent OOB marks are removed.
    /// # C: O(1)
    pub fn readable_len(&self) -> usize { self.queued_len().saturating_sub(self.oob_marks.len()) }

    /// Transfer an already-imported payload into the receive queue. The
    /// compatibility buffer must be empty, making FIFO order unambiguous.
    /// # C: O(1) amortized
    pub fn append_owned(&mut self, data: Vec<u8>) {
        debug_assert!(self.buf.is_empty());
        self.owned_len += data.len();
        let record = self.records.back_mut().expect("owned payload requires its write record");
        debug_assert!(record.owned.is_none());
        record.owned = Some(data);
    }

    /// # C: O(data.len())
    pub fn append_borrowed(&mut self, data: &[u8]) { self.buf.extend(data); }

    /// Copy a logical queue range into `out`. # C: O(offset + len)
    pub fn copy_range(&self, mut offset: usize, len: usize, out: &mut Vec<u8>) {
        let mut left = len;
        for chunk in self.records.iter().filter_map(|record| record.owned.as_ref()) {
            if left == 0 { return; }
            if offset >= chunk.len() { offset -= chunk.len(); continue; }
            let take = core::cmp::min(left, chunk.len() - offset);
            out.extend_from_slice(&chunk[offset..offset + take]);
            left -= take;
            offset = 0;
        }
        left = core::cmp::min(left, self.buf.len().saturating_sub(offset));
        if left != 0 {
            let (head, tail) = self.buf.as_slices();
            let start = core::cmp::min(offset, head.len());
            let from_head = core::cmp::min(left, head.len() - start);
            out.extend_from_slice(&head[start..start + from_head]);
            let tail_start = offset - start;
            out.extend_from_slice(&tail[tail_start..tail_start + (left - from_head)]);
        }
    }

    /// Locate a logical queue range: the `(ptr, len)` spans of it that lie in
    /// owned record allocations, in order, plus a copy of the part held in the
    /// compatibility buffer (which always follows the owned records). The spans
    /// stay valid while the caller excludes consumers and teardown; the copy is
    /// taken now because a writer may reallocate the buffer. # C: O(chunks + tail)
    pub fn payload_spans(&self, mut offset: usize, len: usize) -> (Vec<(*const u8, usize)>, Vec<u8>) {
        let mut spans = Vec::new();
        let mut left = len;
        for chunk in self.records.iter().filter_map(|record| record.owned.as_ref()) {
            if left == 0 { break; }
            if offset >= chunk.len() { offset -= chunk.len(); continue; }
            let take = core::cmp::min(left, chunk.len() - offset);
            spans.push((chunk[offset..].as_ptr(), take));
            left -= take;
            offset = 0;
        }
        let mut tail = Vec::new();
        left = core::cmp::min(left, self.buf.len().saturating_sub(offset));
        if left != 0 {
            tail.reserve_exact(left);
            let (head, rest) = self.buf.as_slices();
            let start = core::cmp::min(offset, head.len());
            let from_head = core::cmp::min(left, head.len() - start);
            tail.extend_from_slice(&head[start..start + from_head]);
            let rest_start = offset - start;
            tail.extend_from_slice(&rest[rest_start..rest_start + (left - from_head)]);
        }
        (spans, tail)
    }

    /// Remove the logical prefix of the queue. # C: O(number of chunks + len)
    pub fn consume(&mut self, mut count: usize) {
        for record in &mut self.records {
            if count == 0 { break; }
            let Some(chunk) = record.owned.as_mut() else { continue };
            let take = core::cmp::min(count, chunk.len());
            if take == chunk.len() { record.owned = None; }
            else { chunk.drain(..take); }
            self.owned_len -= take;
            count -= take;
        }
        let tail = core::cmp::min(count, self.buf.len());
        self.buf.drain(..tail);
    }

    /// # C: O(number of chunks)
    pub fn clear_data(&mut self) {
        for record in &mut self.records { record.owned = None; }
        self.owned_len = 0;
        self.buf.clear();
    }

    /// # C: O(number of chunks)
    pub fn byte_at(&self, mut index: usize) -> Option<u8> {
        for chunk in self.records.iter().filter_map(|record| record.owned.as_ref()) {
            if index < chunk.len() { return Some(chunk[index]); }
            index -= chunk.len();
        }
        self.buf.get(index).copied()
    }
}
