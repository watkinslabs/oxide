use core::sync::atomic::{AtomicBool, Ordering};

use super::NtMutant;

/// One connected registry stream and the exchange gate that belongs to it.
/// Every NT process created from a launch inherits this same object, so the
/// gate is per connection, never per process: a request and its reply form
/// one exchange on the shared byte stream, and two holders with separate gates
/// would interleave frames and read each other's replies.
pub struct NtRegistryEndpoint<S = vfs::FileRef> {
    stream: S,
    exchange: NtMutant,
    torn: AtomicBool,
}

impl<S> NtRegistryEndpoint<S> {
    /// Admit one connected stream with an idle exchange gate. # C: O(1)
    pub fn new(stream: S) -> Self { Self { stream, exchange: NtMutant::new(None), torn: AtomicBool::new(false) } }
    /// Connected stream carrying the framed exchanges. # C: O(1)
    pub fn stream(&self) -> &S { &self.stream }
    /// Gate held for one whole request/reply exchange by any sharer. # C: O(1)
    pub fn exchange(&self) -> &NtMutant { &self.exchange }
    /// Whether an exchange stopped between its first sent byte and its full
    /// reply, leaving the stream position unknown. # C: O(1)
    pub fn is_torn(&self) -> bool { self.torn.load(Ordering::Acquire) }
    /// Record a torn exchange; framing on this stream cannot be recovered. # C: O(1)
    pub fn tear(&self) { self.torn.store(true, Ordering::Release); }
}
