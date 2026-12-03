//! One console session: the server/console link, screen-buffer ids, the
//! host request queue, and the completion handoff to blocked clients.
//!
//! Lock: `state` (`NtConsole`) is held while the session sets or resets its
//! sync events and wakes clients, so event state never disagrees with the
//! queue. A screen buffer leaving `active` is dropped only after `state` is
//! released, since its release re-enters the session.

use alloc::{collections::{BTreeMap, VecDeque}, sync::Arc, vec::Vec};
use sync::{NtConsole, Spinlock};
#[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
use crate::live::WaitList;
use super::super::NtEvent;
use super::uapi::*;
use super::{ConDrvConsole, ConDrvScreenBuffer};

pub const STATUS_SUCCESS: u32 = 0;
pub const STATUS_PENDING: u32 = 0x0000_0103;
pub const STATUS_BUFFER_OVERFLOW: u32 = 0x8000_0005;
pub const STATUS_INVALID_HANDLE: u32 = 0xc000_0008;
pub const STATUS_INVALID_PARAMETER: u32 = 0xc000_000d;
pub const STATUS_NO_MEMORY: u32 = 0xc000_0017;
pub const STATUS_BUFFER_TOO_SMALL: u32 = 0xc000_0023;
pub const STATUS_ACCESS_DENIED: u32 = 0xc000_0022;
pub const STATUS_CANCELLED: u32 = 0xc000_0120;

/// A host's answer to one client request.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConDrvCompletion { pub status: u32, pub information: u64, pub output: Vec<u8> }

/// Outcome of a client operation: answered now, or queued for the host
/// under a request id the client waits on.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum ConDrvSubmit { Done(u32), Queued(u64) }

/// What the host's `next_request` call returns.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ConDrvNext {
    /// The next request: its code, screen-buffer id (0 = input), the
    /// client's output capacity and its input bytes.
    Request { code: u32, output: u32, out_size: u32, input: Vec<u8> },
    /// A read completion was accepted; no request is returned.
    Completed,
    /// Nothing is queued.
    Pending,
    /// The next request's input needs `in_size` bytes of reply space.
    Overflow { in_size: u32 },
    Error(u32),
}

/// One `next_request` call: the previous request's answer and the host's
/// input-availability signal.
pub struct ConDrvHostReply<'a> { pub signal: bool, pub read: bool, pub status: u32, pub output: &'a [u8], pub reply_max: usize }

struct Slot { code: u32, in_size: usize, out_size: usize, input: Option<Vec<u8>>, done: Option<ConDrvCompletion> }
struct HostIoctl { code: u32, output: u32, request: Option<u64> }

struct State {
    server: bool,
    console: bool,
    generation: u64,
    last_id: u32,
    active: Option<Arc<ConDrvScreenBuffer>>,
    queue: VecDeque<HostIoctl>,
    read_queue: VecDeque<HostIoctl>,
    busy: bool,
    renderer: u32,
    next_request: u64,
    slots: BTreeMap<u64, Slot>,
}

/// Shared state of one server and the console it hosts.
pub struct ConDrvSession {
    state: Spinlock<State, NtConsole>,
    server_sync: Arc<NtEvent>,
    console_sync: Arc<NtEvent>,
    #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
    done: WaitList,
}

impl ConDrvSession {
    /// A server with no console yet; its sync starts signaled. # C: O(1)
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Spinlock::new(State { server: true, console: false, generation: 0, last_id: 0, active: None,
                queue: VecDeque::new(), read_queue: VecDeque::new(), busy: false, renderer: 0, next_request: 1,
                slots: BTreeMap::new() }),
            server_sync: NtEvent::new_shared(true, true),
            console_sync: NtEvent::new_shared(true, false),
            #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
            done: WaitList::new(),
        })
    }

    /// Event a wait on the server handle observes: requests are queued. # C: O(1)
    pub fn server_sync(&self) -> Arc<NtEvent> { Arc::clone(&self.server_sync) }
    /// Event a wait on a console, input, output or screen-buffer handle
    /// observes: the host reports input available. # C: O(1)
    pub fn console_sync(&self) -> Arc<NtEvent> { Arc::clone(&self.console_sync) }
    /// Thread id of the host that first fetched a request, 0 before. # C: O(1)
    pub fn renderer(&self) -> u32 { self.state.lock().renderer }

    fn linked(st: &State) -> bool { st.server && st.console }
    fn console_live(st: &State, generation: u64) -> bool { st.console && st.generation == generation }

    fn queue(&self, st: &mut State, code: u32, output: u32, request: Option<(Vec<u8>, usize)>) -> ConDrvSubmit {
        let id = request.map(|(input, out_size)| {
            let id = st.next_request;
            st.next_request += 1;
            st.slots.insert(id, Slot { code, in_size: input.len(), out_size, input: Some(input), done: None });
            id
        });
        st.queue.push_back(HostIoctl { code, output, request: id });
        self.server_sync.set();
        match id { Some(id) => ConDrvSubmit::Queued(id), None => ConDrvSubmit::Done(STATUS_SUCCESS) }
    }

    fn complete(&self, st: &mut State, id: u64, status: u32, output: &[u8]) {
        let Some(slot) = st.slots.get_mut(&id) else { return; };
        if slot.done.is_some() { return; }
        let size = slot.out_size.min(output.len());
        let information = if slot.code == IOCTL_CONDRV_WRITE_FILE { slot.in_size } else { size } as u64;
        slot.done = Some(ConDrvCompletion { status, information, output: output[..size].to_vec() });
        #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
        self.done.wake_all();
    }

    fn cancel_all(&self, st: &mut State) {
        let calls: Vec<HostIoctl> = st.queue.drain(..).chain(st.read_queue.drain(..)).collect();
        for call in calls { if let Some(id) = call.request { self.complete(st, id, STATUS_CANCELLED, &[]); } }
        st.busy = false;
    }

    fn set_active(&self, st: &mut State, buffer: &Arc<ConDrvScreenBuffer>) -> Option<Arc<ConDrvScreenBuffer>> {
        if st.active.as_ref().is_some_and(|active| active.id() == buffer.id()) { return None; }
        let old = st.active.replace(Arc::clone(buffer));
        if st.server { self.queue(st, IOCTL_CONDRV_ACTIVATE, buffer.id(), None); }
        old
    }

    /// Hand out the server's console: one at a time, its first screen
    /// buffer active and announced to no host. # C: O(1)
    pub fn create_console(self: &Arc<Self>) -> Result<Arc<ConDrvConsole>, u32> {
        let mut st = self.state.lock();
        if st.console || !st.server { return Err(STATUS_INVALID_HANDLE); }
        st.generation += 1;
        st.console = true;
        st.last_id = 1;
        let buffer = ConDrvScreenBuffer::new(Arc::clone(self), st.generation, 1);
        let replaced = st.active.replace(buffer);
        if st.queue.is_empty() { self.server_sync.reset(); }
        let console = ConDrvConsole::new(Arc::clone(self), st.generation);
        drop(st);
        drop(replaced);
        Ok(console)
    }

    /// A new screen buffer of console `generation`, announced to the host
    /// and made active when none is. # C: O(1)
    pub fn create_screen_buffer(self: &Arc<Self>, generation: u64) -> Result<Arc<ConDrvScreenBuffer>, u32> {
        let mut st = self.state.lock();
        if !Self::console_live(&st, generation) { return Err(STATUS_INVALID_HANDLE); }
        if st.last_id == u32::MAX { return Err(STATUS_NO_MEMORY); }
        st.last_id += 1;
        let buffer = ConDrvScreenBuffer::new(Arc::clone(self), generation, st.last_id);
        if st.server { self.queue(&mut st, IOCTL_CONDRV_INIT_OUTPUT, buffer.id(), None); }
        let old = if st.active.is_none() { self.set_active(&mut st, &buffer) } else { None };
        drop(st);
        drop(old);
        Ok(buffer)
    }

    /// The active screen buffer of console `generation`. # C: O(1)
    pub fn active(&self, generation: u64) -> Option<Arc<ConDrvScreenBuffer>> {
        let st = self.state.lock();
        if !Self::console_live(&st, generation) { return None; }
        st.active.clone()
    }

    /// Control request on the console itself. # C: O(input)
    pub fn console_ioctl(&self, generation: u64, code: u32, input: Vec<u8>, out_size: usize) -> ConDrvSubmit {
        let mut st = self.state.lock();
        if !Self::console_live(&st, generation) || !st.server || !is_console_code(code) { return ConDrvSubmit::Done(STATUS_INVALID_HANDLE); }
        self.queue(&mut st, code, 0, Some((input, out_size)))
    }

    /// File read of console input: one line-mode read through the host. # C: O(1)
    pub fn console_read(&self, generation: u64, out_size: usize) -> ConDrvSubmit {
        let mut st = self.state.lock();
        if !Self::console_live(&st, generation) || !st.server { return ConDrvSubmit::Done(STATUS_INVALID_HANDLE); }
        self.queue(&mut st, IOCTL_CONDRV_READ_FILE, 0, Some((Vec::new(), out_size)))
    }

    /// Discard pending console input; the host is told, nobody waits. # C: O(1)
    pub fn console_flush(&self, generation: u64) -> u32 {
        let mut st = self.state.lock();
        if !Self::console_live(&st, generation) || !st.server { return STATUS_INVALID_HANDLE; }
        self.queue(&mut st, IOCTL_CONDRV_FLUSH, 0, None);
        STATUS_SUCCESS
    }

    /// File write to screen buffer `buffer`. # C: O(input)
    pub fn screen_buffer_write(&self, buffer: &ConDrvScreenBuffer, input: Vec<u8>) -> ConDrvSubmit {
        let mut st = self.state.lock();
        if !Self::console_live(&st, buffer.generation()) || !st.server { return ConDrvSubmit::Done(STATUS_INVALID_HANDLE); }
        self.queue(&mut st, IOCTL_CONDRV_WRITE_FILE, buffer.id(), Some((input, 0)))
    }

    /// Control request on screen buffer `buffer`; activation is answered
    /// here, reads are refused, the rest go to the host. # C: O(input)
    pub fn screen_buffer_ioctl(&self, buffer: &Arc<ConDrvScreenBuffer>, code: u32, input: Vec<u8>, out_size: usize) -> ConDrvSubmit {
        let mut st = self.state.lock();
        let live = Self::console_live(&st, buffer.generation());
        if code == IOCTL_CONDRV_ACTIVATE {
            if !live { return ConDrvSubmit::Done(STATUS_INVALID_HANDLE); }
            let old = self.set_active(&mut st, buffer);
            drop(st);
            drop(old);
            return ConDrvSubmit::Done(STATUS_SUCCESS);
        }
        if !live || !st.server || !is_console_code(code) || is_blocking_read(code) { return ConDrvSubmit::Done(STATUS_INVALID_HANDLE); }
        self.queue(&mut st, code, buffer.id(), Some((input, out_size)))
    }

    /// Whether the server still hosts a console; a server control request
    /// on a console-less server fails. # C: O(1)
    pub fn hosts_console(&self) -> bool { Self::linked(&self.state.lock()) }

    /// The host's request pump: answer the request it holds, publish its
    /// input signal, and hand it the next request. # C: O(queue + data)
    pub fn next_request(&self, host_tid: u32, reply: ConDrvHostReply<'_>) -> ConDrvNext {
        let mut st = self.state.lock();
        if !Self::linked(&st) { return ConDrvNext::Error(STATUS_INVALID_HANDLE); }
        if st.renderer == 0 { st.renderer = host_tid; }
        if reply.signal { self.console_sync.set(); } else { self.console_sync.reset(); }
        let answered = if reply.read {
            let Some(call) = st.read_queue.pop_front() else { return ConDrvNext::Error(STATUS_INVALID_HANDLE); };
            let waiting: Vec<HostIoctl> = st.read_queue.drain(..).collect();
            st.queue.extend(waiting);
            Some(call)
        } else if st.busy { st.queue.pop_front() } else { None };
        if let Some(call) = answered {
            let status = if reply.status == STATUS_PENDING { STATUS_INVALID_PARAMETER } else { reply.status };
            if let Some(id) = call.request { self.complete(&mut st, id, status, reply.output); }
            if reply.read {
                if st.queue.is_empty() { self.server_sync.reset(); }
                return ConDrvNext::Completed;
            }
            st.busy = false;
        }
        // A blocking read at the head while another read is outstanding
        // waits behind it; every queued read moves, keeping their order.
        if !st.read_queue.is_empty() && st.queue.front().is_some_and(|call| is_blocking_read(call.code)) {
            let (reads, rest): (VecDeque<HostIoctl>, VecDeque<HostIoctl>) = st.queue.drain(..).partition(|call| is_blocking_read(call.code));
            st.read_queue.extend(reads);
            st.queue = rest;
        }
        let next = match st.queue.front() {
            None => ConDrvNext::Pending,
            Some(call) => {
                let (code, output, request) = (call.code, call.output, call.request);
                let in_size = request.and_then(|id| st.slots.get(&id)).map_or(0, |slot| slot.in_size);
                if request.is_some() && reply.reply_max < in_size { ConDrvNext::Overflow { in_size: in_size as u32 } } else {
                    let (out_size, input) = match request.and_then(|id| st.slots.get_mut(&id)) {
                        Some(slot) => (slot.out_size as u32, slot.input.take().unwrap_or_default()),
                        None => (0, Vec::new()),
                    };
                    if is_blocking_read(code) {
                        if let Some(call) = st.queue.pop_front() { st.read_queue.push_back(call); }
                    } else { st.busy = true; }
                    ConDrvNext::Request { code, output, out_size, input }
                }
            }
        };
        if st.queue.is_empty() { self.server_sync.reset(); }
        next
    }

    /// Whether request `id` has its answer (or is gone). # C: O(log N)
    pub fn is_done(&self, id: u64) -> bool { self.state.lock().slots.get(&id).map_or(true, |slot| slot.done.is_some()) }

    /// Take request `id`'s answer, retiring the request. # C: O(log N)
    pub fn take(&self, id: u64) -> Option<ConDrvCompletion> {
        let mut st = self.state.lock();
        if st.slots.get(&id)?.done.is_none() { return None; }
        st.slots.remove(&id).and_then(|slot| slot.done)
    }

    /// Forget request `id` whose client stopped waiting; a later host
    /// answer for it is discarded. # C: O(log N)
    pub fn abandon(&self, id: u64) { self.state.lock().slots.remove(&id); }

    /// Block until request `id` is answered; `None` when the wait is
    /// interrupted, which abandons it. # Sleeps: yes # C: O(N_wakeups)
    /// # Safety: process context, no session lock held.
    #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
    pub unsafe fn wait(&self, id: u64, now: impl Fn() -> u64) -> Option<ConDrvCompletion> {
        // SAFETY: the caller is process context; the predicate takes and
        // releases the session lock itself, holding nothing across the park.
        let outcome = unsafe { crate::live::wait_event_interruptible_until(&self.done, 0, now, || self.is_done(id)) };
        match outcome {
            crate::WaitOutcome::Ready => self.take(id),
            _ => { self.abandon(id); None }
        }
    }

    pub(super) fn server_destroyed(&self) {
        let mut st = self.state.lock();
        self.cancel_all(&mut st);
        st.server = false;
        self.server_sync.set();
    }

    pub(super) fn console_destroyed(&self, generation: u64) {
        let mut st = self.state.lock();
        if !Self::console_live(&st, generation) { return; }
        if st.server { self.cancel_all(&mut st); self.server_sync.set(); }
        st.console = false;
        self.console_sync.reset();
        let active = st.active.take();
        drop(st);
        drop(active);
    }

    pub(super) fn screen_buffer_destroyed(&self, generation: u64, id: u32) {
        let mut st = self.state.lock();
        if Self::console_live(&st, generation) && st.server { self.queue(&mut st, IOCTL_CONDRV_CLOSE_OUTPUT, id, None); }
    }
}

/// `GET_PROCESS_LIST` answer for the attached `pids` within `max` reply
/// bytes: the ids, or the needed count with a too-small status. # C: O(N)
pub fn process_list_reply(pids: &[u32], max: usize) -> (u32, Vec<u8>) {
    if max < core::mem::size_of::<u32>() { return (STATUS_INVALID_PARAMETER, Vec::new()); }
    if pids.len() * core::mem::size_of::<u32>() > max { return (STATUS_BUFFER_TOO_SMALL, (pids.len() as u32).to_le_bytes().to_vec()); }
    (STATUS_SUCCESS, pids.iter().flat_map(|pid| pid.to_le_bytes()).collect())
}

/// `BIND_PID` target for request `input`, the caller's attachment and its
/// parent's id: the process whose console to share. # C: O(1)
pub fn bind_pid_target(input: &[u8], caller_attached: bool, parent: u32) -> Result<u32, u32> {
    let Ok(raw) = <[u8; 4]>::try_from(input) else { return Err(STATUS_INVALID_PARAMETER); };
    if caller_attached { return Err(STATUS_INVALID_HANDLE); }
    let pid = u32::from_le_bytes(raw);
    Ok(if pid == ATTACH_PARENT_PROCESS { parent } else { pid })
}
