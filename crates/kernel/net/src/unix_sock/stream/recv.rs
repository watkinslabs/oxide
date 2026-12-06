use alloc::{vec::Vec};
use core::ops::Deref;

use vfs;

use super::UnixPair;
use super::coalesce::{coalesce_run, report_window, Run, Segment, StopCause};
use super::super::{GcRights, MsgCred, UnixEnd};
use super::types::StreamRecord;

/// Received descriptors plus a stream-control stop marker. `is_empty()` is
/// false at either an SCM_RIGHTS or sender-credential boundary so MSG_WAITALL
/// terminates without syscall-layer knowledge of queue records.
pub struct StreamFiles {
    files: Vec<vfs::FileRef>,
    cred_stop: bool,
    oob_stop: bool,
    /// Writer of the glued bytes: `None` when the run glued none,
    /// `Some(None)` for credential-less bytes.
    sender: Option<Option<MsgCred>>,
}

impl StreamFiles {
    fn new(files: Vec<vfs::FileRef>, cred_stop: bool) -> Self {
        Self { files, cred_stop, oob_stop: false, sender: None }
    }

    fn with_sender(files: Vec<vfs::FileRef>, cred_stop: bool, oob_stop: bool,
        sender: Option<Option<MsgCred>>) -> Self
    { Self { files, cred_stop, oob_stop, sender } }

    /// Whether receive may continue across this control result. An out-of-band
    /// record ends the receive whatever the receiver asked for: in-band data is
    /// never glued across the mark. # C: O(1)
    pub fn stops_waitall(&self, passcred: bool) -> bool {
        !self.files.is_empty() || (passcred && self.cred_stop) || self.oob_stop
    }

    /// The writer this run glued bytes from, for a MSG_WAITALL receive to latch
    /// and carry across a sleep so a later writer cannot be glued on. # C: O(1)
    pub fn committed_sender(&self) -> Option<&MsgCred> { self.sender.as_ref().and_then(Option::as_ref) }

    /// [`Self::committed_sender`] keeping a credential-less writer distinct from
    /// a run that glued nothing; the form a MSG_WAITALL latch carries. # C: O(1)
    pub fn committed_writer(&self) -> Option<Option<&MsgCred>> { self.sender.as_ref().map(Option::as_ref) }
}

/// Whether a stream receive that just glued a run must go back for more bytes.
/// MSG_WAITALL keeps gluing until the buffer fills or a control boundary ends
/// the run; a MSG_PEEK receive that already copied something never does, since
/// it walks off the end of the queue and returns what it has rather than
/// sleeping for a writer. # C: O(1)
pub fn stream_recv_continues(waitall: bool, peek: bool, total: usize, capacity: usize, stopped: bool) -> bool {
    if !waitall || stopped || total >= capacity { return false; }
    !(peek && total != 0)
}

impl Deref for StreamFiles {
    type Target = [vfs::FileRef];
    fn deref(&self) -> &Self::Target { &self.files }
}

impl IntoIterator for StreamFiles {
    type Item = vfs::FileRef;
    type IntoIter = alloc::vec::IntoIter<Self::Item>;
    fn into_iter(self) -> Self::IntoIter { self.files.into_iter() }
}

/// The queued write records as the coalescing rule sees them. # C: O(1)
fn segments(records: &alloc::collections::VecDeque<StreamRecord>)
    -> impl Iterator<Item = Segment<'_>>
{
    records.iter().map(|record| Segment {
        off: record.off, has_rights: !record.rights.is_empty(), cred: record.cred.as_ref()
    })
}

impl UnixPair {
    /// Inspect one boundary-limited stream run and commit it only when
    /// `copy` succeeds. The callback runs with the receive-ring lock dropped
    /// while the reader gate serializes concurrent readers. # C: O(max + rights)
    pub fn read_stream_with<R, E>(&self, end: UnixEnd, max: usize, copy: impl FnOnce(&[u8], usize, Option<(u32, u32, u32)>) -> Result<(R, usize), E>)
        -> Result<Option<(R, StreamFiles, Option<(u32, u32, u32)>)>, E>
    { self.read_stream_with_opts(end, max, false, copy) }

    /// Transactional stream receive with optional non-consuming peek. # C: O(max + rights)
    pub fn read_stream_with_opts<R, E>(&self, end: UnixEnd, max: usize, peek: bool, copy: impl FnOnce(&[u8], usize, Option<(u32, u32, u32)>) -> Result<(R, usize), E>)
        -> Result<Option<(R, StreamFiles, Option<(u32, u32, u32)>)>, E>
    { self.read_stream_with_offset(end, max, peek, 0, false, None, false, copy) }

    /// Transactional stream receive after a non-consuming logical offset.
    ///
    /// `passcred` is whether the RECEIVING socket may pass credentials. Segments
    /// keep being glued into ONE receive until the run rule ends the run; the
    /// receive reports the credential of the first glued segment and the
    /// descriptors of every glued one.
    ///
    /// `committed` carries a MSG_WAITALL receive's already-glued writer across
    /// the sleep it does when the queue runs dry. A different writer at the
    /// cursor then yields a run of NO bytes whose `stops_waitall` is set — a
    /// boundary, distinct from the `Ok(None)` that means nothing is queued.
    /// # C: O(offset + max + rights)
    /// `inline` is the receiving socket's `SO_OOBINLINE`: with it set the
    /// out-of-band byte is delivered here as ordinary data instead of being
    /// stepped over.
    pub fn read_stream_with_offset<R, E>(&self, end: UnixEnd, max: usize, peek: bool, offset: usize, passcred: bool,
        committed: Option<Option<&MsgCred>>, inline: bool,
        copy: impl FnOnce(&[u8], usize, Option<(u32, u32, u32)>) -> Result<(R, usize), E>)
        -> Result<Option<(R, StreamFiles, Option<(u32, u32, u32)>)>, E>
    {
        self.read_stream_parts(end, max, peek, offset, passcred, committed, inline, |parts, rights, cred| {
            if let [one] = parts { return copy(one, rights, cred); }
            let mut flat = Vec::with_capacity(parts.iter().map(|part| part.len()).sum());
            for part in parts { flat.extend_from_slice(part); }
            copy(&flat, rights, cred)
        })
    }

    /// [`Self::read_stream_with_offset`] handing `copy` the run as the queued
    /// records' own payload slices, in stream order, the way the reference
    /// copies each queued buffer straight to the receiver: no intermediate
    /// snapshot of bytes that already sit in a stable record allocation. Only
    /// bytes in the compatibility buffer, which a writer may reallocate, are
    /// snapshotted under the ring lock. # C: O(offset + max + rights)
    #[allow(clippy::too_many_arguments)]
    pub fn read_stream_parts<R, E>(&self, end: UnixEnd, max: usize, peek: bool, offset: usize, passcred: bool,
        committed: Option<Option<&MsgCred>>, inline: bool,
        copy: impl FnOnce(&[&[u8]], usize, Option<(u32, u32, u32)>) -> Result<(R, usize), E>)
        -> Result<Option<(R, StreamFiles, Option<(u32, u32, u32)>)>, E>
    {
        // Usercopy may fault and sleep. Serialize readers with a sleepable
        // gate, and keep the ring Spinlock only around the snapshot/commit.
        // SAFETY: this receive runs in process context and holds no spinlock.
        let _recv_gate = unsafe { self.recv_gate.lock() };
        let mut g = match end {
            UnixEnd::A => self.b_to_a.lock(),
            UnixEnd::B => self.a_to_b.lock(),
        };
        // Step over the out-of-band records standing in front of this receive
        // BEFORE any of the in-band boundary work: a consuming step retires
        // them, which moves `consumed`, and every index below is taken from it.
        let head = g.consumed.saturating_add(offset as u64);
        let window = g.oob_window(head, peek, inline);
        let ring_off = window.head.saturating_sub(g.consumed) as usize;
        // The ordinary send/receive pair has exactly one skb-shaped record.
        // Read it directly: the generic iterator is only needed to discover a
        // boundary among multiple writes or across a WAITALL continuation.
        let one = offset == 0 && committed.is_none() && g.records.len() == 1
            && window.head == g.consumed && window.stop == g.produced;
        let run = if one {
            let record = g.records.front().unwrap();
            Run { stop: g.produced, cause: StopCause::Drained, identity: record.cred.as_ref() }
        } else {
            coalesce_run(segments(&g.records), window.head, g.produced, passcred, committed)
        };
        let Run { stop: run_stop, cause: run_cause, identity } = run;
        let identity = identity.cloned();
        let stop = core::cmp::min(run_stop, window.stop);
        let cap = core::cmp::min(ring_off.saturating_add(max),
            stop.saturating_sub(g.consumed) as usize);
        let data_end = core::cmp::min(cap, g.queued_len());
        let take = core::cmp::min(max, data_end.saturating_sub(ring_off));
        // Ancillary data belongs to the segments the copied bytes reach; a peek
        // continuation must not report what its earlier step already did.
        let reached = g.consumed.saturating_add((ring_off + take) as u64);
        let reported_through = if peek && ring_off != 0 { Some(g.consumed) } else { None };
        let (report_start, report_count) = if one {
            (0, usize::from(take != 0))
        } else { report_window(segments(&g.records), reached, reported_through) };
        let rights_len = if one {
            g.records.front().map_or(0, |record| record.rights.len())
        } else {
            g.records.iter().skip(report_start).take(report_count)
                .map(|record| record.rights.len()).sum()
        };
        // Rendered for the READER's pid namespace.
        let head = if report_count == 0 { None } else { g.records.get(report_start) };
        let cred_out = head.and_then(|record| record.cred.as_ref().map(MsgCred::ids_for_reader));
        let sender = if take != 0 { Some(identity) } else { None };
        // A run the committed writer ended at the cursor carries no bytes and no
        // ancillary data, yet is NOT an empty queue: report it so a MSG_WAITALL
        // caller ends its receive instead of sleeping on data it may not glue.
        let ended_at_cursor = run_cause == StopCause::Sender && run_stop <= window.head;
        if ring_off >= data_end && report_count == 0 && !ended_at_cursor { return Ok(None); }
        // The receive gate excludes every consumer and teardown while the ring
        // lock is dropped. Writers may move the Vec header in the deque but do
        // not move or mutate its allocation, so the payload pointer stays live.
        // The receive gate excludes every consumer and teardown while the ring
        // lock is dropped. Writers may move a Vec header in the deque but do
        // not move or mutate its allocation, so owned payload pointers stay
        // live. The compatibility buffer has no such guarantee: its share of
        // the run is snapshotted here.
        let (spans, tail) = g.payload_spans(ring_off, take);
        // Do not invoke the usercopy while the receive-ring Spinlock is held:
        // a demand fault can enter inode_wait and schedule here.
        drop(g);
        let mut parts: Vec<&[u8]> = Vec::with_capacity(spans.len() + 1);
        // SAFETY: each span names bytes of an owned record allocation; the
        // recv_gate held above excludes consumers and teardown, and writers only append.
        for &(ptr, len) in &spans { parts.push(unsafe { core::slice::from_raw_parts(ptr, len) }); }
        if !tail.is_empty() { parts.push(&tail); }
        let result = copy(&parts, rights_len, cred_out);
        let (copied, commit) = result?;
        let commit = core::cmp::min(commit, take);
        let reached_stop = commit == take && ring_off.saturating_add(take) == cap;
        let cred_stop = run_cause == StopCause::Sender && reached_stop;
        // The window's boundary only ends the receive when it is the one the
        // copy actually reached; the in-band rule may have stopped it sooner.
        let oob_stop = window.oob_stop && window.stop <= run_stop && reached_stop;
        let mut g = match end {
            UnixEnd::A => self.b_to_a.lock(),
            UnixEnd::B => self.a_to_b.lock(),
        };
        if peek {
            let mut files = Vec::with_capacity(rights_len);
            for record in g.records.iter().skip(report_start).take(report_count) {
                files.extend(record.rights.clone_files());
            }
            return Ok(Some((copied, StreamFiles::with_sender(files, cred_stop, oob_stop, sender), cred_out)));
        }
        g.consume(commit);
        g.consumed += commit as u64;
        // A segment is retired once its last byte is gone; a segment only
        // partly drained keeps its record so the bytes still queued name their
        // sender, but gives up its descriptors with its first delivered byte.
        let mut rights_out: Vec<GcRights> = Vec::new();
        if one && g.consumed == g.produced {
            let record = g.records.pop_front().unwrap();
            if !record.rights.is_empty() { rights_out.push(record.rights); }
        }
        loop {
            let Some(record) = g.records.front() else { break };
            if record.off >= g.consumed { break; }
            let segment_end = g.records.get(1).map(|next| next.off).unwrap_or(g.produced);
            if segment_end <= g.consumed {
                let record = g.records.pop_front().unwrap();
                if !record.rights.is_empty() { rights_out.push(record.rights); }
                continue;
            }
            let Some(record) = g.records.front_mut() else { break };
            if !record.rights.is_empty() {
                rights_out.push(core::mem::replace(&mut record.rights, GcRights::from_files(Vec::new())));
            }
            break;
        }
        drop(g);
        #[cfg(target_os = "oxide-kernel")]
        if commit != 0 {
            let waiters = self.writer_waiters(end.other());
            if waiters.has_waiters() { waiters.wake_all(); }
            super::super::wake_peer_subs(self, end, vfs::POLL_OUT);
        }
        let mut files = Vec::new();
        for rights in rights_out { files.extend(rights.take_files()); }
        Ok(Some((copied, StreamFiles::with_sender(files, cred_stop, oob_stop, sender), cred_out)))
    }

    /// Boundary-aware infallible stream drain used by legacy receive paths. # C: O(max + rights)
    pub fn read_stream(&self, end: UnixEnd, max: usize) -> (Vec<u8>, StreamFiles, Option<(u32, u32, u32)>) {
        self.read_stream_passcred(end, max, false)
    }

    /// `read_stream` for a receiver whose socket may pass credentials. # C: O(max + rights)
    pub fn read_stream_passcred(&self, end: UnixEnd, max: usize, passcred: bool)
        -> (Vec<u8>, StreamFiles, Option<(u32, u32, u32)>)
    {
        self.read_stream_with_offset(end, max, false, 0, passcred, None, false,
            |data, _, _| Ok::<_, core::convert::Infallible>((data.to_vec(), data.len())))
            .unwrap_or_else(|never| match never {})
            .map(|(data, files, cred)| (data, files, cred))
            .unwrap_or_else(|| (Vec::new(), StreamFiles::new(Vec::new(), false), None))
    }
}
