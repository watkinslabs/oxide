//! One server instance of a named pipe and the connection it carries.
//!
//! The server end exists for the instance's whole life; a client end exists
//! per connection. A connection is identified by `generation`: a client
//! handle from an earlier connection keeps its generation and finds the
//! pipe disconnected. Each end owns the messages it will read, its held
//! reads and flushes, and its own read and completion modes.

use alloc::{collections::VecDeque, sync::Arc, vec::Vec};
#[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))] use crate::live::WaitList;
use sync::{Spinlock, TaskList as TaskListClass};

use super::io::{Issued, PipeOp, PipeResult, Retired};
use super::message::{Message, MessageQueue};
use super::named::NtPipe;
use super::uapi::*;

/// One end of a connection.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum NtPipeSide { Server, Client }

impl NtPipeSide {
    const fn index(self) -> usize { match self { Self::Server => 0, Self::Client => 1 } }
}

const SERVER: usize = 0;
const CLIENT: usize = 1;
const fn peer(index: usize) -> usize { 1 - index }

struct End {
    state: u32,
    queue: MessageQueue,
    reads: VecDeque<(PipeOp, usize)>,
    flushes: Vec<PipeOp>,
    message_read: bool,
    nonblocking: bool,
    buffer_size: usize,
}

impl End {
    fn new(state: u32, message_read: bool, nonblocking: bool, buffer_size: u32) -> Self {
        Self { state, queue: MessageQueue::default(), reads: VecDeque::new(), flushes: Vec::new(),
            message_read, nonblocking, buffer_size: buffer_size as usize }
    }
}

struct Inner {
    ends: [End; 2],
    listen: Vec<PipeOp>,
    generation: u64,
    linked: bool,
}

/// Snapshot returned by `FSCTL_PIPE_PEEK`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NtPipePeek { pub status: u32, pub state: u32, pub available: usize, pub message_length: usize, pub data: Vec<u8> }

/// `FILE_PIPE_LOCAL_INFORMATION` fields in record order.
pub type NtPipeLocalInfo = [u32; 10];

pub struct NtPipeInstance {
    pipe: Arc<NtPipe>,
    inner: Spinlock<Inner, TaskListClass>,
    /// Process id that opened each end, by side (server, client); 0 unset.
    pub(super) pids: [core::sync::atomic::AtomicU32; 2],
    /// Woken after every retirement so synchronous issuers recheck.
    #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))] pub(super) waiters: WaitList,
}

impl NtPipeInstance {
    /// A new instance is listening from creation.
    pub(super) fn new(pipe: Arc<NtPipe>) -> Self {
        let config = pipe.config();
        let server = End::new(FILE_PIPE_LISTENING_STATE, config.message_read(), config.nonblocking(), config.inbound_quota);
        let client = End::new(FILE_PIPE_DISCONNECTED_STATE, false, false, config.outbound_quota);
        Self { pipe, inner: Spinlock::new(Inner { ends: [server, client], listen: Vec::new(), generation: 0, linked: false }),
            pids: [core::sync::atomic::AtomicU32::new(0), core::sync::atomic::AtomicU32::new(0)],
            #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))] waiters: WaitList::new() }
    }

    pub fn pipe(&self) -> &Arc<NtPipe> { &self.pipe }

    fn finish(&self, retired: Retired) -> Option<PipeResult> {
        let own = retired.run();
        #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))] self.waiters.wake_all();
        own
    }

    fn issued(&self, retired: Retired) -> Issued {
        match self.finish(retired) { Some(result) => Issued::Done(result), None => Issued::Pending }
    }

    /// Connection generation `generation` addresses the client end now.
    fn current(inner: &Inner, side: NtPipeSide, generation: u64) -> bool {
        side == NtPipeSide::Server || (inner.linked || inner.ends[CLIENT].state == FILE_PIPE_CLOSING_STATE) && inner.generation == generation
    }

    /// Whether `generation` still addresses end `side`. # C: O(1)
    pub(super) fn is_current(&self, side: NtPipeSide, generation: u64) -> bool { Self::current(&self.inner.lock(), side, generation) }

    /// Attach a client to this instance if it is still listening; retires
    /// pending listens. Returns the new connection's generation. # C: O(listens)
    pub(super) fn accept(&self) -> Option<u64> {
        let mut retired = Retired::new(None);
        let mut inner = self.inner.lock();
        if inner.ends[SERVER].state != FILE_PIPE_LISTENING_STATE { return None; }
        inner.generation += 1;
        inner.linked = true;
        inner.ends[SERVER].state = FILE_PIPE_CONNECTED_STATE;
        let config = self.pipe.config();
        inner.ends[CLIENT] = End::new(FILE_PIPE_CONNECTED_STATE, false, false, config.outbound_quota);
        for op in inner.listen.drain(..) { retired.push(op, PipeResult::status(STATUS_SUCCESS)); }
        let generation = inner.generation;
        drop(inner);
        self.finish(retired);
        Some(generation)
    }

    pub(super) fn is_listening(&self) -> bool { self.inner.lock().ends[SERVER].state == FILE_PIPE_LISTENING_STATE }

    /// `FSCTL_PIPE_LISTEN` on the server end. # C: O(1)
    pub(super) fn listen(&self, op: PipeOp) -> (Issued, bool) {
        let mut inner = self.inner.lock();
        let mut relisted = false;
        match inner.ends[SERVER].state {
            FILE_PIPE_LISTENING_STATE => {}
            FILE_PIPE_DISCONNECTED_STATE => { inner.ends[SERVER].state = FILE_PIPE_LISTENING_STATE; relisted = true; }
            FILE_PIPE_CONNECTED_STATE => return (Issued::Failed(STATUS_PIPE_CONNECTED), false),
            _ => return (Issued::Failed(STATUS_PIPE_CLOSING), false),
        }
        if inner.ends[SERVER].nonblocking { return (Issued::Failed(STATUS_PIPE_LISTENING), relisted); }
        inner.listen.push(op);
        (Issued::Pending, relisted)
    }

    /// `FSCTL_PIPE_DISCONNECT` on the server end: data is discarded and the
    /// client end, if any, is cut off. # C: O(messages + ops)
    pub(super) fn disconnect(&self) -> u32 {
        let mut retired = Retired::new(None);
        let mut inner = self.inner.lock();
        match inner.ends[SERVER].state {
            FILE_PIPE_CONNECTED_STATE | FILE_PIPE_CLOSING_STATE => {}
            FILE_PIPE_LISTENING_STATE => return STATUS_PIPE_LISTENING,
            _ => return STATUS_PIPE_DISCONNECTED,
        }
        Self::disconnect_end(&mut inner, SERVER, STATUS_PIPE_DISCONNECTED, &mut retired);
        inner.generation += 1;
        drop(inner);
        self.finish(retired);
        STATUS_SUCCESS
    }

    /// Mark `index` (and its linked peer) disconnected or closing, failing
    /// held reads, flushes and held peer writes with `status`.
    fn disconnect_end(inner: &mut Inner, index: usize, status: u32, retired: &mut Retired) {
        let linked = core::mem::replace(&mut inner.linked, false);
        let state = if status == STATUS_PIPE_DISCONNECTED { FILE_PIPE_DISCONNECTED_STATE } else { FILE_PIPE_CLOSING_STATE };
        let targets: &[usize] = if linked { &[SERVER, CLIENT] } else if index == SERVER { &[SERVER] } else { &[CLIENT] };
        for &target in targets {
            let end = &mut inner.ends[target];
            end.state = state;
            for (op, _) in end.reads.drain(..) { retired.push(op, PipeResult::status(status)); }
            for op in end.flushes.drain(..) { retired.push(op, PipeResult::status(status)); }
            end.queue.terminate_writers(status, status == STATUS_PIPE_DISCONNECTED, retired);
        }
    }

    /// Final close of one end. # C: O(messages + ops)
    pub(super) fn close(&self, side: NtPipeSide, generation: u64) {
        let mut retired = Retired::new(None);
        let mut inner = self.inner.lock();
        if !Self::current(&inner, side, generation) { return; }
        if side == NtPipeSide::Server {
            for op in inner.listen.drain(..) { retired.push(op, PipeResult::status(STATUS_HANDLES_CLOSED)); }
        }
        Self::disconnect_end(&mut inner, side.index(), STATUS_PIPE_BROKEN, &mut retired);
        drop(inner);
        self.finish(retired);
    }

    /// `NtReadFile` of at most `capacity` bytes. # C: O(capacity + messages)
    pub(super) fn read(&self, side: NtPipeSide, generation: u64, capacity: usize, op: PipeOp) -> Issued {
        let mut retired = Retired::new(Some(op.id()));
        let mut inner = self.inner.lock();
        if !Self::current(&inner, side, generation) { return Issued::Failed(STATUS_PIPE_DISCONNECTED); }
        let index = side.index();
        let end = &inner.ends[index];
        match end.state {
            FILE_PIPE_CONNECTED_STATE if end.nonblocking && end.queue.is_empty() => return Issued::Failed(STATUS_PIPE_EMPTY),
            FILE_PIPE_CONNECTED_STATE => {}
            FILE_PIPE_DISCONNECTED_STATE => return Issued::Failed(STATUS_PIPE_DISCONNECTED),
            FILE_PIPE_LISTENING_STATE => return Issued::Failed(STATUS_PIPE_LISTENING),
            _ if end.queue.is_empty() => return Issued::Failed(STATUS_PIPE_BROKEN),
            _ => {}
        }
        inner.ends[index].reads.push_back((op, capacity));
        Self::pump(&mut inner, index, &mut retired);
        drop(inner);
        self.issued(retired)
    }

    /// `NtWriteFile`: the whole buffer becomes one message for the peer. The
    /// write retires once the reader's queued bytes fit its buffer.
    /// # C: O(bytes + messages)
    pub(super) fn write(&self, side: NtPipeSide, generation: u64, data: Vec<u8>, op: PipeOp) -> Issued {
        let mut retired = Retired::new(Some(op.id()));
        let mut inner = self.inner.lock();
        if !Self::current(&inner, side, generation) { return Issued::Failed(STATUS_PIPE_DISCONNECTED); }
        let index = side.index();
        match inner.ends[index].state {
            FILE_PIPE_CONNECTED_STATE => {}
            FILE_PIPE_DISCONNECTED_STATE => return Issued::Failed(STATUS_PIPE_DISCONNECTED),
            FILE_PIPE_LISTENING_STATE => return Issued::Failed(STATUS_PIPE_LISTENING),
            _ => return Issued::Failed(STATUS_PIPE_CLOSING),
        }
        if !self.pipe.config().message_type() && data.is_empty() { return Issued::Done(PipeResult::status(STATUS_SUCCESS)); }
        inner.ends[peer(index)].queue.messages.push_back(Message { data, read_pos: 0, writer: Some(op) });
        Self::pump(&mut inner, peer(index), &mut retired);
        drop(inner);
        self.issued(retired)
    }

    /// `FSCTL_PIPE_TRANSCEIVE`: write one message without holding the
    /// writer, then read the reply in message mode. # C: O(bytes + messages)
    pub(super) fn transceive(&self, side: NtPipeSide, generation: u64, data: Vec<u8>, capacity: usize, op: PipeOp) -> Issued {
        let mut retired = Retired::new(Some(op.id()));
        let mut inner = self.inner.lock();
        if !Self::current(&inner, side, generation) || !inner.linked {
            return Issued::Failed(if Self::current(&inner, side, generation) { STATUS_INVALID_PIPE_STATE } else { STATUS_PIPE_DISCONNECTED });
        }
        let index = side.index();
        if !inner.ends[index].message_read { return Issued::Failed(STATUS_INVALID_READ_MODE); }
        if !inner.ends[index].queue.is_empty() { return Issued::Failed(STATUS_PIPE_BUSY); }
        inner.ends[peer(index)].queue.messages.push_back(Message { data, read_pos: 0, writer: None });
        Self::pump(&mut inner, peer(index), &mut retired);
        inner.ends[index].reads.push_back((op, capacity));
        Self::pump(&mut inner, index, &mut retired);
        drop(inner);
        self.issued(retired)
    }

    /// `NtFlushBuffersFile`: held until the peer has read every message.
    /// # C: O(1)
    pub(super) fn flush(&self, side: NtPipeSide, generation: u64, op: PipeOp) -> Issued {
        let mut inner = self.inner.lock();
        if !Self::current(&inner, side, generation) { return Issued::Failed(STATUS_PIPE_DISCONNECTED); }
        let index = side.index();
        if !inner.linked || inner.ends[peer(index)].queue.is_empty() { return Issued::Done(PipeResult::status(STATUS_SUCCESS)); }
        inner.ends[index].flushes.push(op);
        Issued::Pending
    }

    /// Serve held reads of end `index` and retire writers and flushes the
    /// reads made room for.
    fn pump(inner: &mut Inner, index: usize, retired: &mut Retired) {
        let writer_nonblocking = inner.ends[peer(index)].nonblocking;
        let end = &mut inner.ends[index];
        while !end.queue.is_empty() {
            let Some((op, capacity)) = end.reads.pop_front() else { break; };
            let result = end.queue.read(capacity, end.message_read, retired);
            retired.push(op, result);
        }
        end.queue.reselect_writers(end.buffer_size, writer_nonblocking, retired);
        if end.queue.is_empty() {
            for op in inner.ends[peer(index)].flushes.drain(..) { retired.push(op, PipeResult::status(STATUS_SUCCESS)); }
        }
    }

    /// Retire operations issued through end `side` that `cancel` selects.
    /// # C: O(ops + messages)
    pub(super) fn cancel(&self, side: NtPipeSide, generation: u64, select: impl Fn(&PipeOp) -> bool) -> bool {
        let mut retired = Retired::new(None);
        let mut inner = self.inner.lock();
        if !Self::current(&inner, side, generation) { return false; }
        let index = side.index();
        let mut found = false;
        let end = &mut inner.ends[index];
        let mut keep = VecDeque::new();
        for (op, capacity) in end.reads.drain(..) {
            if select(&op) { found = true; retired.push(op, PipeResult::status(STATUS_CANCELLED)); } else { keep.push_back((op, capacity)); }
        }
        end.reads = keep;
        let mut keep = Vec::new();
        for op in end.flushes.drain(..) {
            if select(&op) { found = true; retired.push(op, PipeResult::status(STATUS_CANCELLED)); } else { keep.push(op); }
        }
        end.flushes = keep;
        if side == NtPipeSide::Server {
            let mut keep = Vec::new();
            for op in inner.listen.drain(..) {
                if select(&op) { found = true; retired.push(op, PipeResult::status(STATUS_CANCELLED)); } else { keep.push(op); }
            }
            inner.listen = keep;
        }
        found |= inner.ends[peer(index)].queue.cancel_writers(&select, STATUS_CANCELLED, &mut retired);
        // A cancelled write that empties the peer's queue releases this
        // end's held flushes, as a read draining it would.
        Self::pump(&mut inner, peer(index), &mut retired);
        drop(inner);
        self.finish(retired);
        found
    }

    /// `FSCTL_PIPE_PEEK` of at most `capacity` data bytes. # C: O(capacity + messages)
    pub(super) fn peek(&self, side: NtPipeSide, generation: u64, capacity: usize) -> Result<NtPipePeek, u32> {
        let inner = self.inner.lock();
        if !Self::current(&inner, side, generation) { return Err(STATUS_PIPE_DISCONNECTED); }
        let end = &inner.ends[side.index()];
        // A closing end with nothing left to read is broken, as a read of it is.
        if end.state == FILE_PIPE_CLOSING_STATE && end.queue.is_empty() { return Err(STATUS_PIPE_BROKEN); }
        if end.state != FILE_PIPE_CONNECTED_STATE && end.state != FILE_PIPE_CLOSING_STATE { return Err(STATUS_INVALID_PIPE_STATE); }
        let available = end.queue.available();
        let mut reply = capacity.min(available);
        let message_length = if available != 0 && self.pipe.config().message_type() {
            end.queue.messages.front().map_or(0, Message::remaining)
        } else { 0 };
        if message_length != 0 { reply = reply.min(message_length); }
        let mut data = Vec::with_capacity(reply);
        for message in &end.queue.messages {
            let count = (reply - data.len()).min(message.remaining());
            data.extend_from_slice(&message.data[message.read_pos..message.read_pos + count]);
            if data.len() == reply { break; }
        }
        let status = if message_length > reply { STATUS_BUFFER_OVERFLOW } else { STATUS_SUCCESS };
        Ok(NtPipePeek { status, state: end.state, available, message_length, data })
    }

    /// `FilePipeInformation` read: (read mode, completion mode). # C: O(1)
    pub(super) fn modes(&self, side: NtPipeSide, generation: u64) -> Result<[u32; 2], u32> {
        let inner = self.inner.lock();
        if !Self::current(&inner, side, generation) { return Err(STATUS_PIPE_DISCONNECTED); }
        let end = &inner.ends[side.index()];
        Ok([u32::from(end.message_read), u32::from(end.nonblocking)])
    }

    /// `FilePipeInformation` write. A message read mode needs a message pipe.
    /// # C: O(1)
    pub(super) fn set_modes(&self, side: NtPipeSide, generation: u64, read_mode: u32, completion_mode: u32) -> u32 {
        let mut inner = self.inner.lock();
        if !Self::current(&inner, side, generation) { return STATUS_PIPE_DISCONNECTED; }
        if read_mode > 1 || completion_mode > 1 || (read_mode == 1 && !self.pipe.config().message_type()) { return STATUS_INVALID_PARAMETER; }
        let end = &mut inner.ends[side.index()];
        end.message_read = read_mode == 1;
        end.nonblocking = completion_mode == 1;
        STATUS_SUCCESS
    }

    /// `FilePipeLocalInformation` for end `side`. # C: O(messages)
    pub(super) fn local_information(&self, side: NtPipeSide, generation: u64) -> Result<NtPipeLocalInfo, u32> {
        let inner = self.inner.lock();
        if !Self::current(&inner, side, generation) { return Err(STATUS_PIPE_DISCONNECTED); }
        let config = self.pipe.config();
        let end = &inner.ends[side.index()];
        let configuration = match config.sharing {
            FILE_SHARE_READ => FILE_PIPE_OUTBOUND,
            FILE_SHARE_WRITE => FILE_PIPE_INBOUND,
            _ => FILE_PIPE_FULL_DUPLEX,
        };
        let end_kind = if side == NtPipeSide::Server { FILE_PIPE_SERVER_END } else { FILE_PIPE_CLIENT_END };
        let write_quota = if side == NtPipeSide::Client { config.inbound_quota } else { config.outbound_quota };
        Ok([u32::from(config.message_type()), configuration, config.max_instances, self.pipe.instances(),
            config.inbound_quota, end.queue.available().min(u32::MAX as usize) as u32, config.outbound_quota,
            write_quota, end.state, end_kind])
    }

    /// Whether `op` is no longer held by this instance. # C: O(ops + messages)
    pub fn retired(&self, id: u64) -> bool {
        let inner = self.inner.lock();
        let held = |op: &PipeOp| op.id() == id;
        !(inner.listen.iter().any(held)
            || inner.ends.iter().any(|end| end.reads.iter().any(|(op, _)| held(op)) || end.flushes.iter().any(held)
                || end.queue.messages.iter().any(|message| message.writer.as_ref().is_some_and(held))))
    }
}
