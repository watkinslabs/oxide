use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};
use sync::{Spinlock, TaskList as TaskListClass};

#[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
use crate::live::WaitList;

/// Signal mask of every wait on a registry server call: the endpoint gate and
/// each reply read. The reference client retries a signal-interrupted read
/// and never abandons a call, so only a fatal signal (the thread dying) ends
/// it; an exchange it ends leaves its debt for the next caller to settle.
pub const REGISTRY_CALL_WAIT: crate::WaitState = crate::WaitState::Killable;

/// One NT process's own connection to the registry service: the connected
/// stream, the service address it reached, and the gate that orders this
/// process's threads on it. Each NT process holds its own endpoint; a child
/// connects anew to `service()` at creation, so no two processes ever write
/// frames on one stream.
pub struct NtRegistryEndpoint<S = vfs::FileRef> {
    stream: S,
    service: Vec<u8>,
    busy: AtomicBool,
    #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
    waiters: WaitList,
    torn: AtomicBool,
    debt: Spinlock<ExchangeDebt, TaskListClass>,
}

/// What an interrupted exchange still owes its stream: request bytes the
/// service has not yet received and replies it will still send. The next
/// exchange settles it before its own request, so the stream stays framed.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ExchangeDebt {
    /// Tail of a request whose first bytes already left.
    pub unsent: Vec<u8>,
    /// Replies owed to abandoned requests, the partly read one included.
    pub replies: u32,
    /// Length prefix bytes of the first owed reply read so far.
    pub header: [u8; 4],
    /// How many of `header` are valid.
    pub header_read: u8,
    /// Body bytes of the first owed reply still unread, once its header is whole.
    pub body_left: u32,
}

impl ExchangeDebt {
    /// Nothing owed. # C: O(1)
    pub fn is_settled(&self) -> bool { self.unsent.is_empty() && self.replies == 0 }
}

/// Exclusive use of one endpoint's stream for a whole request/reply exchange.
/// Dropping it on any return path, including an interrupted read, releases
/// the gate; ownership is the guard, never a thread id.
pub struct RegistryExchange<'a, S> { endpoint: &'a NtRegistryEndpoint<S> }

impl<S> NtRegistryEndpoint<S> {
    /// Admit one connected stream reached at `service`, gate idle. # C: O(service)
    pub fn new(stream: S, service: Vec<u8>) -> Self {
        Self { stream, service, busy: AtomicBool::new(false),
            #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
            waiters: WaitList::new(), torn: AtomicBool::new(false),
            debt: Spinlock::new(ExchangeDebt { unsent: Vec::new(), replies: 0, header: [0; 4], header_read: 0, body_left: 0 }) }
    }
    /// Socket address this connection was made to; a child connects here. # C: O(1)
    pub fn service(&self) -> &[u8] { &self.service }
    /// Take the gate if no exchange is in progress. # C: O(1)
    pub fn try_enter(&self) -> Option<RegistryExchange<'_, S>> {
        self.busy.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire).ok()?;
        Some(RegistryExchange { endpoint: self })
    }
    /// Take the gate, sleeping while a sibling thread's exchange runs.
    /// Killable: an ordinary signal never abandons a server call, so only a
    /// fatal one ends the wait, with `None`.
    /// # SAFETY: process context holding no spinlock; `self` outlives the wait.
    /// # C: O(N_wakeups)
    /// # Sleeps: yes
    #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
    pub unsafe fn enter(&self, now: impl Fn() -> u64) -> Option<RegistryExchange<'_, S>> {
        let mut held = None;
        // SAFETY: forwarded contract; the predicate touches only this endpoint.
        let outcome = unsafe { crate::live::wait_event(&self.waiters, REGISTRY_CALL_WAIT, 0, now, || {
            held = self.try_enter(); held.is_some()
        }) };
        if outcome == crate::WaitOutcome::Ready { held } else { None }
    }
    /// Whether the stream's framing was lost to a stream error. An
    /// interrupted exchange is not torn: its debt is settled by the next.
    /// # C: O(1)
    pub fn is_torn(&self) -> bool { self.torn.load(Ordering::Acquire) }
    fn leave(&self) {
        self.busy.store(false, Ordering::Release);
        // Every waiter re-tests: an interrupted waiter leaves without taking
        // the gate, so a single wake could be lost on it.
        #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
        self.waiters.wake_all();
    }
}

impl<S> RegistryExchange<'_, S> {
    /// Connected stream, reachable only while the gate is held. # C: O(1)
    pub fn stream(&self) -> &S { &self.endpoint.stream }
    /// Whether the stream's framing was already lost. # C: O(1)
    pub fn is_torn(&self) -> bool { self.endpoint.is_torn() }
    /// Record a torn exchange; framing on this stream cannot be recovered. # C: O(1)
    pub fn tear(&self) { self.endpoint.torn.store(true, Ordering::Release); }
    /// Take what earlier interrupted exchanges still owe; only the gate
    /// holder settles it. # C: O(1)
    pub fn take_debt(&self) -> ExchangeDebt { core::mem::take(&mut *self.endpoint.debt.lock()) }
    /// Leave `debt` for the next exchange to settle. # C: O(1)
    pub fn owe(&self, debt: ExchangeDebt) { *self.endpoint.debt.lock() = debt; }
}

impl<S> Drop for RegistryExchange<'_, S> {
    fn drop(&mut self) { self.endpoint.leave(); }
}

#[cfg(test)]
#[path = "registry_endpoint_tests.rs"]
mod tests;
