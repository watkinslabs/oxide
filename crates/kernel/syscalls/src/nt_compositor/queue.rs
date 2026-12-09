use alloc::{collections::VecDeque, vec::Vec};
use syscall::nt_compositor::{self as wire, Opcode, Record};

/// `NoDisplay`: the caller's desktop has no display connection, so it is
/// served by the null display driver (`membership::Registry::serving`).
/// `Disconnected`: a connection that existed has ended.
/// `Interrupted`: a fatal signal ended the caller's wait for queue room.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransportError { Invalid, Full, Disconnected, Unknown, NoMemory, Busy, Timeout, NoDisplay, Interrupted }
impl TransportError {
    /// Whether this answer is the null display driver: the window exists,
    /// messages flow, and the display-side operation completes having shown
    /// nothing. Every display-side caller treats it as success.
    /// # C: O(1)
    pub const fn null_driver(self) -> bool { matches!(self, Self::NoDisplay) }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Completion { Pending, Presented, Failed(u32) }
/// What one acknowledgement settled. A refusal is the desktop saying it did
/// not carry out the record it was handed, and for a drawing submission
/// nobody waits on that verdict: unless it is observed here it is observed
/// nowhere, and the window simply keeps its last pixels.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Settled { Presented, Carried, Refused { opcode: Opcode, status: u32 } }
pub(super) struct Prepared { bytes: Vec<u8>, hwnd: u64, opcode: Opcode }

/// Whether a submission refused with `result` waits for the desktop to drain
/// the queue and retries. A full queue is back pressure, not a refusal: a
/// display client's request waits for its connection's output to drain, a
/// window creation never fails because the display is behind, and a surface
/// flush blocks until the display releases room rather than losing its
/// pixels. Only a record no queue could ever hold is refused outright. # C: O(1)
#[cfg_attr(not(any(test, target_os = "oxide-kernel")), allow(dead_code))]
pub(super) fn waits_for_room(result: &Result<u64, TransportError>, charge: usize) -> bool {
    matches!(result, Err(TransportError::Full)) && Queue::admissible(charge)
}
/// How one wait for queue room ended.
#[cfg_attr(not(any(test, target_os = "oxide-kernel")), allow(dead_code))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Park { Woken, Fatal }
/// The one admission path for every record, awaited or not: enqueue, and while
/// the queue is full park until the desktop drains it or the connection ends,
/// then retry. Only a fatal signal ends the wait early (`Interrupted`); the
/// record is then never queued. A frame is not coalesced here: the window's
/// unsent frames were already withdrawn into the one being submitted
/// (`Queue::withdraw_frames`), so what remains queued belongs to the socket,
/// other windows or controls, and only the desktop's progress frees it.
/// `enqueue` runs under the queue owner's lock; `park` holds no lock.
/// # C: O(1) per attempt; # Sleeps: in `park`
#[cfg_attr(not(any(test, target_os = "oxide-kernel")), allow(dead_code))]
pub(super) fn admit(prepared: Prepared, awaited: bool,
    mut enqueue: impl FnMut(&mut Option<Prepared>, bool) -> Result<u64, TransportError>,
    mut park: impl FnMut(usize) -> Park) -> Result<u64, TransportError> {
    let charge = prepared.charge();
    let mut prepared = Some(prepared);
    loop {
        let result = enqueue(&mut prepared, awaited);
        if !waits_for_room(&result, charge) { return result; }
        if park(charge) == Park::Fatal { return Err(TransportError::Interrupted); }
    }
}
/// Frame payload offset of its damage rectangle, after extent, stride and format.
const FRAME_DAMAGE_OFFSET: usize = 16;
struct Entry { sequence: u64, hwnd: u64, opcode: Opcode, charge: usize, bytes: Option<Vec<u8>>, result: Completion, sent: bool, ack: Option<u32>, awaited: bool }
pub struct Queue { entries: VecDeque<Entry>, bytes: usize, next: u64, dead: bool }

impl Prepared {
    pub(super) fn new(opcode: Opcode, hwnd: u64, payload: Vec<u8>) -> Result<Self, TransportError> {
        if opcode.from_backend() { return Err(TransportError::Invalid); }
        let bytes = Record::new(opcode, 1, hwnd, payload).and_then(|r| r.encode())
            .map_err(|error| if error == wire::Error::Allocation { TransportError::NoMemory } else { TransportError::Invalid })?;
        Ok(Self { bytes, hwnd, opcode })
    }
    /// Queue bytes this record holds once admitted. # C: O(1)
    #[cfg_attr(not(any(test, target_os = "oxide-kernel")), allow(dead_code))]
    pub(super) fn charge(&self) -> usize { self.bytes.len() }
}

impl Queue {
    /// # C: O(1)
    pub const fn new() -> Self { Self { entries: VecDeque::new(), bytes: 0, next: 1, dead: false } }
    /// Reserve every queue slot before the binding is published. # C: O(records)
    pub fn try_new() -> Result<Self, TransportError> {
        let mut queue = Self::new();
        queue.entries.try_reserve_exact(wire::MAX_QUEUED_RECORDS).map_err(|_| TransportError::NoMemory)?;
        Ok(queue)
    }
    /// Whether a record of `charge` bytes fits the queue as it stands. # C: O(1)
    pub fn has_room(&self, charge: usize) -> bool {
        self.entries.len() < wire::MAX_QUEUED_RECORDS && charge <= wire::MAX_QUEUED_BYTES.saturating_sub(self.bytes)
    }
    /// Whether a record of `charge` bytes fits an empty queue. # C: O(1)
    pub const fn admissible(charge: usize) -> bool { charge <= wire::MAX_QUEUED_BYTES }
    /// Payload copy and validation have already finished outside the queue lock.
    /// `awaited` records whether a caller will consume this record's completion:
    /// an unawaited one releases its slot the moment it settles, because no
    /// `take_completion` will ever come for it. # C: O(1)
    pub(super) fn enqueue_prepared(&mut self, prepared: &mut Option<Prepared>, awaited: bool) -> Result<u64, TransportError> {
        if self.dead { return Err(TransportError::Disconnected); }
        let charge = prepared.as_ref().ok_or(TransportError::Invalid)?.bytes.len();
        if !self.has_room(charge) { return Err(TransportError::Full); }
        let sequence = self.next;
        let next = sequence.checked_add(1).ok_or(TransportError::Full)?;
        self.entries.try_reserve(1).map_err(|_| TransportError::NoMemory)?;
        let Prepared { mut bytes, hwnd, opcode } = prepared.take().ok_or(TransportError::Invalid)?;
        bytes[16..24].copy_from_slice(&sequence.to_le_bytes());
        self.entries.push_back(Entry { sequence, hwnd, opcode, charge, bytes: Some(bytes), result: Completion::Pending, sent: false, ack: None, awaited });
        self.bytes += charge; self.next = next; Ok(sequence)
    }
    /// Hand the next unsent record to the socket, with the sequence its
    /// acknowledgement will carry. Records stream out back to back: the
    /// socket's own capacity is the flow control, and a record already in
    /// flight never stops the one behind it. Stopping until the desktop
    /// answered made every later record wait a whole application round trip,
    /// which is head-of-line blocking, not back pressure. # C: O(records)
    pub fn take_send(&mut self) -> Option<(u64, Vec<u8>)> {
        if self.dead { return None; }
        let entry = self.entries.iter_mut().find(|e| e.bytes.is_some())?;
        let sequence = entry.sequence;
        entry.bytes.take().map(|bytes| (sequence, bytes))
    }
    /// Take back every frame of `hwnd` the socket has not started: the union
    /// of their damage, for the window's owner to fold into the frame that
    /// replaces them. A display is handed a window's current pixels, not the
    /// history of them: while the desktop drains slower than the window
    /// paints, each queued frame is a picture the next one already replaces,
    /// and keeping them shows every intermediate size of a live resize, ever
    /// later, while the window's real extent waits behind them. A record
    /// already handed to the socket is the desktop's and stays.
    /// # C: O(records)
    pub fn withdraw_frames(&mut self, hwnd: u64) -> Option<wire::Damage> {
        if self.dead { return None; }
        let mut union: Option<wire::Damage> = None;
        let mut released = 0;
        self.entries.retain(|e| {
            if e.opcode != Opcode::Frame || e.hwnd != hwnd || e.awaited { return true; }
            let Some(bytes) = e.bytes.as_ref() else { return true; };
            let at = wire::HEADER_LEN + FRAME_DAMAGE_OFFSET;
            let Some(damage) = bytes.get(at..at + 16).and_then(|b| wire::Damage::decode(b).ok()) else { return true; };
            union = Some(match union { None => damage, Some(u) => wire::Damage { left: u.left.min(damage.left), top: u.top.min(damage.top),
                right: u.right.max(damage.right), bottom: u.bottom.max(damage.bottom) } });
            released += e.charge; false
        });
        self.bytes -= released; union
    }
    /// A drawing submission as `binding::submit` makes one: nobody awaits it.
    #[cfg(test)]
    pub(crate) fn enqueue_unawaited(&mut self, record: Record) -> Result<u64, TransportError> {
        let mut prepared = Some(Prepared::new(record.header.opcode, record.header.hwnd, record.payload)?);
        self.enqueue_prepared(&mut prepared, false)
    }
    /// Answers what the acknowledgement settled: pixels the desktop confirms
    /// it was handed, a control request it carried out, or a refusal.
    /// # C: O(records)
    pub fn acknowledge(&mut self, sequence: u64, hwnd: u64, status: u32) -> Result<Settled, TransportError> {
        if self.dead { return Err(TransportError::Disconnected); }
        let entry = self.entries.iter_mut().find(|e| e.sequence == sequence && e.hwnd == hwnd).ok_or(TransportError::Unknown)?;
        // A record still holding its bytes was never handed to the socket, so
        // the peer cannot have received it; twice-acknowledged is the same
        // protocol violation. Both end the connection at the reader.
        if entry.ack.is_some() || entry.bytes.is_some() { return Err(TransportError::Unknown); }
        entry.ack = Some(status);
        let settled = match (status, entry.opcode) {
            (0, Opcode::Frame) => Settled::Presented,
            (0, _) => Settled::Carried,
            (status, opcode) => Settled::Refused { opcode, status },
        };
        if !entry.sent { return Ok(settled); }
        let sequence = entry.sequence;
        self.settle(sequence, status);
        Ok(settled)
    }

    /// Publish one record's terminal result and release the transaction. A
    /// record nobody waits on releases its queue slot here rather than growing
    /// the queue until the connection is torn down. # C: O(records)
    fn settle(&mut self, sequence: u64, status: u32) {
        let Some(index) = self.entries.iter().position(|e| e.sequence == sequence) else { return; };
        self.entries[index].result = if status == 0 { Completion::Presented } else { Completion::Failed(status) };
        if self.entries[index].awaited { return; }
        if let Some(entry) = self.entries.remove(index) { self.bytes -= entry.charge; }
    }
    /// ACK can race final socket return; completion needs both whole transfer and ACK. # C: O(records)
    pub fn sent(&mut self, sequence: u64) -> Result<(), TransportError> {
        if self.dead { return Err(TransportError::Disconnected); }
        let entry = self.entries.iter_mut().find(|e| e.sequence == sequence).ok_or(TransportError::Unknown)?;
        if entry.bytes.is_some() { return Err(TransportError::Unknown); }
        entry.sent = true;
        let status = entry.ack;
        if let Some(status) = status { self.settle(sequence, status); }
        Ok(())
    }
    /// Pending queries do not release queue capacity; completed queries consume it. # C: O(records)
    pub fn take_completion(&mut self, sequence: u64) -> Result<Completion, TransportError> {
        if self.dead { return Err(TransportError::Disconnected); }
        let i = self.entries.iter().position(|e| e.sequence == sequence).ok_or(TransportError::Unknown)?;
        let result = self.entries[i].result;
        if result != Completion::Pending { let entry = self.entries.remove(i).ok_or(TransportError::Unknown)?; self.bytes -= entry.charge; }
        Ok(result)
    }
    /// # C: O(records)
    pub fn has_send(&self) -> bool { !self.dead && self.entries.iter().any(|e| e.bytes.is_some()) }
    /// # C: O(records)
    pub fn completion_ready(&self, sequence: u64) -> bool {
        self.dead || self.entries.iter().find(|e| e.sequence == sequence).map_or(true, |e| e.result != Completion::Pending)
    }
    /// # C: O(1)
    pub fn is_dead(&self) -> bool { self.dead }
    /// # C: O(records)
    pub fn close(&mut self) { self.dead = true; self.entries.clear(); self.bytes = 0; }
}
