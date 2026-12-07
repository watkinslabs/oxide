use alloc::{vec::Vec};

use vfs;

use super::UnixPair;
use super::super::{GcRights, UnixEnd};

/// Outcome of [`UnixPair::read_or_park`]: data drained, peer-closed EOF, or the
/// caller was registered on the reader wait list and must now `schedule()`.
pub enum ReadOutcome {
    Data(Vec<u8>),
    Reset,
    Eof,
    Parked,
}

impl UnixPair {
    /// Drain up to `max` bytes from the ring `end` reads from, as a
    /// plain `read(2)`/`recvfrom(2)` with no control buffer and no
    /// credential passing.
    /// # C: O(min(max, queue))
    pub fn read(&self, end: UnixEnd, max: usize) -> Vec<u8> {
        self.read_passcred(end, max, false, false)
    }

    /// `read` for a receiver whose socket may pass credentials.
    ///
    /// This path has NO ancillary buffer, so any SCM_RIGHTS descriptors
    /// riding the drained bytes are DISCARDED — the receiver is told
    /// nothing about them beyond the truncation it cannot observe here.
    /// The boundaries they create are still honoured: the receive stops
    /// after a descriptor-bearing segment, and, when `passcred`, before a
    /// segment stamped by a different writer. Discarded descriptors are
    /// released AFTER the ring lock is dropped (closing a file may take
    /// other locks — never under the ring spinlock).
    /// # C: O(min(max, queue) + segments)
    pub fn read_passcred(&self, end: UnixEnd, max: usize, passcred: bool, inline: bool) -> Vec<u8> {
        // SAFETY: stream reads run in process context and may take this sleepable gate.
        let _recv_gate = unsafe { self.recv_gate.lock() };
        let mut rights_later: Vec<GcRights> = Vec::new();
        let out = {
            let mut g = match end {
                UnixEnd::A => self.b_to_a.lock(),
                UnixEnd::B => self.a_to_b.lock(),
            };
            // The out-of-band records in front of this read are retired first;
            // `consumed` moves with them, so every bound below comes after.
            let head = g.consumed;
            let window = g.oob_window(head, false, inline);
            let stop = super::coalesce::coalesce_stop(
                g.records.iter().map(|record| super::coalesce::Segment {
                    off: record.off, has_rights: !record.rights.is_empty(),
                    cred: record.cred.as_ref(),
                }), g.consumed, g.produced, passcred);
            let allowed = core::cmp::min(stop, window.stop).saturating_sub(g.consumed) as usize;
            let take = core::cmp::min(core::cmp::min(max, allowed), g.queued_len());
            let mut out = Vec::with_capacity(take);
            g.copy_range(0, take, &mut out);
            g.consume(take);
            g.consumed += take as u64;
            // A segment gives up its descriptors as soon as ANY of its bytes
            // has been handed over without a cmsg, and is retired once its
            // last byte is gone. A partly-drained segment stays so the bytes
            // still queued keep naming their sender.
            loop {
                let Some(record) = g.records.front() else { break };
                if record.off >= g.consumed { break; }
                let segment_end = g.records.get(1).map(|next| next.off).unwrap_or(g.produced);
                if segment_end <= g.consumed {
                    let record = g.records.pop_front().unwrap();
                    if !record.rights.is_empty() { rights_later.push(record.rights); }
                    continue;
                }
                let Some(record) = g.records.front_mut() else { break };
                if !record.rights.is_empty() {
                    rights_later.push(core::mem::replace(&mut record.rights,
                        GcRights::from_files(Vec::new())));
                }
                break;
            }
            out
        };
        let mut drop_later: Vec<vfs::FileRef> = Vec::new();
        for rights in rights_later { drop_later.extend(rights.take_files()); }
        drop(drop_later);
        super::super::collect_scm_rights();
        #[cfg(target_os = "oxide-kernel")]
        if !out.is_empty() {
            let waiters = self.writer_waiters(end.other());
            if waiters.has_waiters() { waiters.wake_all(); }
            super::super::wake_peer_subs(self, end, vfs::POLL_OUT);
        }
        out
    }

    /// Linux `prepare_to_wait` for a blocking stream read: atomically, under
    /// the read-ring lock, either hand back available data / EOF, or register
    /// the caller on the reader wait list and report `Parked`. `write_inner`
    /// takes this SAME ring lock to push bytes and only wakes AFTER dropping
    /// it, so a writer is serialized behind us - it cannot slip a write+wake
    /// between our emptiness check and our park and lose the wakeup. This
    /// closes the check-then-park race in `read_unix_stream_blocking` that
    /// stalled the D-Bus private-connection stream read (gdm greeter). Caller
    /// MUST `schedule()` after a `Parked` return (the ring lock is released
    /// here). # C: O(min(max, queue))
    pub fn read_or_park(&self, end: UnixEnd, max: usize, deadline_ns: u64, passcred: bool,
        inline: bool, state: sched::WaitState) -> ReadOutcome {
        let read_ring = match end {
            UnixEnd::A => &self.b_to_a,
            UnixEnd::B => &self.a_to_b,
        };
        let g = read_ring.lock();
        if g.queued_len() != 0 {
            drop(g);
            return ReadOutcome::Data(self.read_passcred(end, max, passcred, inline));
        }
        if self.take_reset(end) {
            drop(g);
            return ReadOutcome::Reset;
        }
        if g.closed_writer || g.reader_shutdown {
            drop(g);
            return ReadOutcome::Eof;
        }
        // Register on the wait list while STILL holding the read-ring lock:
        // the writer must take this lock to push, so it can only wake us
        // after we are already on the list.
        // SAFETY: running task on this CPU; preempt-off owned by the syscall
        // stub; park_with_deadline marks Sleeping + enqueues on the WaitList;
        // the ring lock is dropped below and the caller owns the schedule().
        unsafe { self.reader_waiters(end).prepare_to_wait_state_with_deadline(deadline_ns, state); }
        drop(g);
        ReadOutcome::Parked
    }

    /// MSG_PEEK variant of `read`: copy without draining.
    /// # C: O(min(max, queued))
    pub fn peek(&self, end: UnixEnd, max: usize, inline: bool) -> Vec<u8> {
        // SAFETY: stream peeks run in process context and may take this sleepable gate.
        let _recv_gate = unsafe { self.recv_gate.lock() };
        let mut g = match end {
            UnixEnd::A => self.b_to_a.lock(),
            UnixEnd::B => self.a_to_b.lock(),
        };
        // A peek steps over the out-of-band records in front of it without
        // retiring them, so the next receive still meets them.
        let head = g.consumed;
        let window = g.oob_window(head, true, inline);
        let start = window.head.saturating_sub(g.consumed) as usize;
        let end_index = core::cmp::min(window.stop.saturating_sub(g.consumed) as usize, g.queued_len());
        let take = core::cmp::min(max, end_index.saturating_sub(start));
        let mut out = Vec::with_capacity(take);
        g.copy_range(start, take, &mut out);
        out
    }
}
