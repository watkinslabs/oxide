//! Registry key service-handle, transport, and pending-notification lifetime.
//!
//! One payload is retained by every duplicated handle to the same key object.
//! Final handle release drains its watches and closes its service handle; the
//! syscall boundary supplies framed transport and completion mechanics.

use alloc::{boxed::Box, sync::Arc, vec::Vec};
use sync::{Spinlock, TaskList as TaskListClass};
use super::{IoCancel, IoOwner};

/// Connection-bound registry request/reply transport.
pub trait NtRegistryTransport: Send + Sync {
    /// Exchange one complete framed request. # C: transport; # Sleeps: yes
    fn transact(&self, frame: &[u8]) -> Option<Vec<u8>>;
    /// The process connection the transport speaks on, whose notification
    /// stream delivers this key's fired subscriptions. # C: O(1)
    fn endpoint(&self) -> Option<Arc<super::NtRegistryEndpoint>> { None }
}

/// Terminal result of one pending registry notification.
pub enum RegistryWatchEnd {
    /// The registry owner reported the subscribed mutation.
    Notification,
    /// Cancellation or final key-object close ended the request.
    Status(u32),
}

/// One pending notification owned by its key object, registered through
/// handle `handle` of handle table `table`.
pub struct RegistryWatch {
    subscription: u64,
    owner: IoOwner,
    table: u64,
    handle: u32,
    complete: Box<dyn FnOnce(RegistryWatchEnd) + Send>,
}

impl RegistryWatch {
    /// Bind a service subscription to its issuer, the handle it was
    /// registered through, and its completion. # C: O(1)
    pub fn new(subscription: u64, owner: IoOwner, table: u64, handle: u32, complete: Box<dyn FnOnce(RegistryWatchEnd) + Send>) -> Self {
        Self { subscription, owner, table, handle, complete }
    }
    fn finish(self, end: RegistryWatchEnd) { (self.complete)(end); }
}

struct RegistryKeyState {
    watches: Vec<RegistryWatch>,
    close: Option<Box<dyn FnOnce() + Send>>,
    closed: bool,
}

/// Canonical native key payload shared by every duplicate NT handle.
pub struct NtRegistryKey {
    remote: u64,
    transport: Arc<dyn NtRegistryTransport>,
    state: Spinlock<RegistryKeyState, TaskListClass>,
}

impl NtRegistryKey {
    /// Retain one service handle and its connection until final NT close. # C: O(1)
    pub fn new(remote: u64, transport: Arc<dyn NtRegistryTransport>, close: Option<Box<dyn FnOnce() + Send>>) -> Arc<Self> {
        Arc::new(Self { remote, transport, state: Spinlock::new(RegistryKeyState { watches: Vec::new(), close, closed: false }) })
    }
    /// Service-local opaque key handle. # C: O(1)
    pub fn remote(&self) -> u64 { self.remote }
    /// Retain the connection-bound transport for a related key open. # C: O(1)
    pub fn transport(&self) -> Arc<dyn NtRegistryTransport> { Arc::clone(&self.transport) }
    /// Exchange through the connection that created this service handle. # C: transport; # Sleeps: yes
    pub fn transact(&self, frame: &[u8]) -> Option<Vec<u8>> { self.transport.transact(frame) }
    /// Queue one pending notification, or retire it if final close won. # C: O(1)
    pub fn add_watch(&self, watch: RegistryWatch) {
        let watch = {
            let mut state = self.state.lock();
            if state.closed { Some(watch) } else { state.watches.push(watch); None }
        };
        if let Some(watch) = watch { watch.finish(RegistryWatchEnd::Status(super::STATUS_HANDLES_CLOSED)); }
    }
    /// Snapshot subscription identities without retaining completion ownership. # C: O(N)
    pub fn subscriptions(&self) -> Vec<u64> { self.state.lock().watches.iter().map(|watch| watch.subscription).collect() }
    /// Complete one subscription after the service reported its mutation. # C: O(N)
    pub fn notify(&self, subscription: u64) -> bool {
        let watch = {
            let mut state = self.state.lock();
            let Some(index) = state.watches.iter().position(|watch| watch.subscription == subscription) else { return false };
            state.watches.remove(index)
        };
        watch.finish(RegistryWatchEnd::Notification); true
    }
    /// Cancel matching operations after dropping the key-state lock. A
    /// notification belongs to the process, not the thread that asked for
    /// it: its issuer's exit leaves it pending, as the object server keeps
    /// it until the handle closes. # C: O(N)
    pub fn cancel(&self, cancel: IoCancel, status: u32) -> bool {
        if matches!(cancel, IoCancel::ThreadExit { .. }) { return false; }
        let taken: Vec<RegistryWatch> = {
            let mut state = self.state.lock();
            let (taken, kept) = core::mem::take(&mut state.watches).into_iter().partition(|watch| cancel.matches(watch.owner));
            state.watches = kept; taken
        };
        let any = !taken.is_empty();
        for watch in taken { watch.finish(RegistryWatchEnd::Status(status)); }
        any
    }
    /// Handle `handle` of table `table` closed: the notification registered
    /// through it ends, whatever other handle keeps the key. # C: O(N)
    pub fn handle_closed(&self, table: u64, handle: u32) {
        let taken: Vec<RegistryWatch> = {
            let mut state = self.state.lock();
            let (taken, kept) = core::mem::take(&mut state.watches).into_iter().partition(|watch| watch.table == table && watch.handle == handle);
            state.watches = kept; taken
        };
        for watch in taken { watch.finish(RegistryWatchEnd::Status(super::STATUS_HANDLES_CLOSED)); }
    }
    /// Drain notifications then close the service handle exactly once. # C: O(N) plus transport
    pub fn last_handle_closed(&self, status: u32) {
        let (watches, close) = {
            let mut state = self.state.lock();
            state.closed = true;
            (core::mem::take(&mut state.watches), state.close.take())
        };
        for watch in watches { watch.finish(RegistryWatchEnd::Status(status)); }
        if let Some(close) = close { close(); }
    }
}

impl Drop for NtRegistryKey {
    fn drop(&mut self) { self.last_handle_closed(super::STATUS_HANDLES_CLOSED); }
}

#[cfg(test)]
#[path = "registry_key_tests.rs"]
mod tests;
