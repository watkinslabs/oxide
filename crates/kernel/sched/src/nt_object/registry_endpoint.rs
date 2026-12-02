use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

#[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
use crate::live::WaitList;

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
            waiters: WaitList::new(), torn: AtomicBool::new(false) }
    }
    /// Socket address this connection was made to; a child connects here. # C: O(1)
    pub fn service(&self) -> &[u8] { &self.service }
    /// Take the gate if no exchange is in progress. # C: O(1)
    pub fn try_enter(&self) -> Option<RegistryExchange<'_, S>> {
        self.busy.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire).ok()?;
        Some(RegistryExchange { endpoint: self })
    }
    /// Take the gate, sleeping while a sibling thread's exchange runs.
    /// `None` when a signal interrupts the wait.
    /// # SAFETY: process context holding no spinlock; `self` outlives the wait.
    /// # C: O(N_wakeups)
    /// # Sleeps: yes
    #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
    pub unsafe fn enter(&self, now: impl Fn() -> u64) -> Option<RegistryExchange<'_, S>> {
        let mut held = None;
        // SAFETY: forwarded contract; the predicate touches only this endpoint.
        let outcome = unsafe { crate::live::wait_event_interruptible_until(&self.waiters, 0, now, || {
            held = self.try_enter(); held.is_some()
        }) };
        if outcome == crate::WaitOutcome::Ready { held } else { None }
    }
    /// Whether an exchange stopped between its first sent byte and its full
    /// reply, leaving the stream position unknown. # C: O(1)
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
}

impl<S> Drop for RegistryExchange<'_, S> {
    fn drop(&mut self) { self.endpoint.leave(); }
}
