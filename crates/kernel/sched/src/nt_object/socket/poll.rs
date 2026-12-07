//! `IOCTL_AFD_POLL` requests. A request names several sockets; it is held
//! in one system-wide list until a named socket signals an event the
//! request asked for, until its timeout, or until it is cancelled. Exclusive
//! polls on one socket replace each other: a newer exclusive poll completes
//! the older one.

use alloc::{boxed::Box, sync::{Arc, Weak}, vec::Vec};
use core::sync::atomic::{AtomicU64, Ordering};
use sync::{Spinlock, TaskList as PollLock};
use super::object::NtSocket;
use super::uapi::{AFD_POLL_CLOSE, STATUS_SUCCESS, STATUS_TIMEOUT};
use crate::nt_object::{IoCancel, IoOwner};

static NEXT_POLL: AtomicU64 = AtomicU64::new(1);
static POLLS: Spinlock<Vec<Arc<PollReq>>, PollLock> = Spinlock::new(Vec::new());

/// One socket a poll request names.
pub struct PollEntry {
    pub socket: Arc<NtSocket>,
    /// Handle value reported back for this entry.
    pub handle: u64,
    /// Requested `AFD_POLL_*` flags.
    pub mask: u32,
    /// Signalled flags (0 while unsignalled) and their status.
    pub flags: u32,
    pub status: u32,
}

/// One signalled entry as reported: handle, flags, status.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct PollSignal { pub handle: u64, pub flags: u32, pub status: u32 }

/// Reports a completed poll: final status and the signalled entries.
pub type PollCompletion = Box<dyn FnOnce(u32, Vec<PollSignal>) + Send>;

struct PollInner { entries: Vec<PollEntry>, pending: bool, completion: Option<PollCompletion> }

/// One held poll request.
pub struct PollReq {
    pub id: u64,
    pub owner: IoOwner,
    pub exclusive: bool,
    /// Timeout as the caller passed it, echoed in the output.
    pub orig_timeout: i64,
    /// Monotonic expiry; 0 for none.
    pub deadline_ns: u64,
    /// Socket whose handle the request was issued through.
    pub issuer: Weak<NtSocket>,
    inner: Spinlock<PollInner, PollLock>,
}

impl PollReq {
    pub fn new(owner: IoOwner, exclusive: bool, orig_timeout: i64, deadline_ns: u64, issuer: &Arc<NtSocket>,
               entries: Vec<PollEntry>, completion: PollCompletion) -> Arc<Self> {
        Arc::new(Self { id: NEXT_POLL.fetch_add(1, Ordering::Relaxed), owner, exclusive, orig_timeout, deadline_ns,
            issuer: Arc::downgrade(issuer), inner: Spinlock::new(PollInner { entries, pending: false, completion: Some(completion) }) })
    }

    /// Whether the request is still held. # C: O(1)
    pub fn is_pending(&self) -> bool { self.inner.lock().completion.is_some() }

    /// Record a signal for every entry naming `socket` whose mask meets
    /// `flags`; true when one was recorded. # C: O(entries)
    pub fn signal(&self, socket: &Arc<NtSocket>, flags: u32, status: u32) -> bool {
        let mut inner = self.inner.lock();
        if inner.completion.is_none() { return false; }
        let pending = inner.pending;
        let mut hit = false;
        for entry in inner.entries.iter_mut().filter(|entry| Arc::ptr_eq(&entry.socket, socket)) {
            if entry.mask & flags == 0 { continue; }
            entry.flags = entry.mask & flags;
            entry.status = status;
            hit = true;
            // A held request completes on its first signalled entry; later
            // entries naming the same socket stay unsignalled.
            if pending { break; }
        }
        hit
    }

    /// The scan a request makes once at issue, after host readiness was
    /// dispatched: an entry naming `socket` still unsignalled reports the
    /// flags `socket`'s state alone carries (`state_flags`, the readiness
    /// flags of an empty host event), so a connected socket with nothing to
    /// read or write still answers `AFD_POLL_CONNECT` at once. # C: O(entries)
    pub fn signal_state(&self, socket: &Arc<NtSocket>, state_flags: u32) -> bool {
        let mut inner = self.inner.lock();
        if inner.completion.is_none() { return false; }
        let mut hit = false;
        for entry in inner.entries.iter_mut().filter(|entry| Arc::ptr_eq(&entry.socket, socket) && entry.flags == 0) {
            if entry.mask & state_flags == 0 { continue; }
            entry.flags = entry.mask & state_flags;
            entry.status = 0;
            hit = true;
        }
        hit
    }

    /// Whether any entry is signalled. # C: O(entries)
    pub fn any_signalled(&self) -> bool { self.inner.lock().entries.iter().any(|entry| entry.flags != 0) }

    /// Sockets named by the request. # C: O(entries)
    pub fn sockets(&self) -> Vec<Arc<NtSocket>> { self.inner.lock().entries.iter().map(|entry| Arc::clone(&entry.socket)).collect() }

    /// Interest (`AFD_POLL_*`) the request has in `socket`. # C: O(entries)
    pub fn mask_for(&self, socket: &Arc<NtSocket>) -> u32 {
        let inner = self.inner.lock();
        if inner.completion.is_none() { return 0; }
        inner.entries.iter().filter(|entry| Arc::ptr_eq(&entry.socket, socket)).fold(0, |acc, entry| acc | entry.mask)
    }

    /// Hold the request: later signals complete it. # C: O(1)
    pub fn set_pending(&self) { self.inner.lock().pending = true; }
    fn held_pending(&self) -> bool { self.inner.lock().pending }
}

/// Publish `req` system-wide, letting exclusive polls replace each other. # C: O(N_polls × entries)
pub fn register(req: &Arc<PollReq>) {
    for socket in req.sockets() {
        let main = socket.main_poll.load(Ordering::Acquire);
        let mut main_live = main != 0;
        if main_live && req.exclusive {
            if let Some(old) = find(main) { if old.exclusive { complete(&old, STATUS_SUCCESS); main_live = false; } }
        }
        if !main_live || find(main).is_none() { socket.main_poll.store(req.id, Ordering::Release); }
    }
    POLLS.lock().push(Arc::clone(req));
}

fn find(id: u64) -> Option<Arc<PollReq>> { POLLS.lock().iter().find(|req| req.id == id).cloned() }

/// Complete `req` with `status`, reporting its signalled entries; a request
/// already completed is left alone. # C: O(N_polls + entries)
pub fn complete(req: &Arc<PollReq>, status: u32) {
    let (completion, signals, sockets) = {
        let mut inner = req.inner.lock();
        let Some(completion) = inner.completion.take() else { return };
        let signals: Vec<PollSignal> = if status == STATUS_SUCCESS {
            inner.entries.iter().filter(|entry| entry.flags != 0)
                .map(|entry| PollSignal { handle: entry.handle, flags: entry.flags, status: entry.status }).collect()
        } else { Vec::new() };
        let sockets: Vec<Arc<NtSocket>> = inner.entries.iter().map(|entry| Arc::clone(&entry.socket)).collect();
        (completion, signals, sockets)
    };
    for socket in &sockets {
        let _ = socket.main_poll.compare_exchange(req.id, 0, Ordering::AcqRel, Ordering::Acquire);
    }
    POLLS.lock().retain(|held| held.id != req.id);
    completion(status, signals);
}

/// Held requests naming `socket`. # C: O(N_polls × entries)
pub fn naming(socket: &Arc<NtSocket>) -> Vec<Arc<PollReq>> {
    let all: Vec<Arc<PollReq>> = POLLS.lock().clone();
    all.into_iter().filter(|req| req.mask_for(socket) != 0 || req.sockets().iter().any(|held| Arc::ptr_eq(held, socket))).collect()
}

/// Union of the interest held requests have in `socket`. # C: O(N_polls × entries)
pub fn interest(socket: &Arc<NtSocket>) -> u32 {
    let all: Vec<Arc<PollReq>> = POLLS.lock().clone();
    all.iter().fold(0, |acc, req| acc | req.mask_for(socket))
}

/// Signal `socket`'s `flags` with `status` to every held request; a held
/// (pending) request that records a signal completes. # C: O(N_polls × entries)
pub fn signal_socket(socket: &Arc<NtSocket>, flags: u32, status: u32) {
    for req in naming(socket) {
        if req.signal(socket, flags, status) && req.held_pending() { complete(&req, STATUS_SUCCESS); }
    }
}

/// The last handle to `socket` closed: every request naming it reports it
/// closed. # C: O(N_polls × entries)
pub fn socket_closed(socket: &Arc<NtSocket>) {
    for req in naming(socket) {
        let hit = {
            let mut inner = req.inner.lock();
            if inner.completion.is_none() { false } else {
                let mut hit = false;
                for entry in inner.entries.iter_mut().filter(|entry| Arc::ptr_eq(&entry.socket, socket)) {
                    entry.flags = AFD_POLL_CLOSE;
                    entry.status = 0;
                    hit = true;
                }
                hit
            }
        };
        if hit { complete(&req, STATUS_SUCCESS); }
    }
}

/// Complete requests whose timeout passed at `now_ns`; returns the earliest
/// remaining deadline (0: none). # C: O(N_polls)
pub fn expire(now_ns: u64) -> u64 {
    let all: Vec<Arc<PollReq>> = POLLS.lock().clone();
    let mut next = 0u64;
    for req in all {
        if req.deadline_ns == 0 { continue; }
        if req.deadline_ns <= now_ns { complete(&req, STATUS_TIMEOUT); continue; }
        next = if next == 0 { req.deadline_ns } else { next.min(req.deadline_ns) };
    }
    next
}

/// Cancel requests issued through `issuer` in `scope`; true when any matched. # C: O(N_polls)
pub fn cancel(issuer: &Arc<NtSocket>, scope: IoCancel, status: u32) -> bool {
    let all: Vec<Arc<PollReq>> = POLLS.lock().clone();
    let mut any = false;
    for req in all {
        let from = req.issuer.upgrade().is_some_and(|held| Arc::ptr_eq(&held, issuer));
        if from && scope.matches(req.owner) && req.is_pending() { complete(&req, status); any = true; }
    }
    any
}
