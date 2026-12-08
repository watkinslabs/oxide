// Descriptor-chain ownership: which request rides which virtqueue head.
//
// The request object is the chain's token, as with Linux's virtqueue
// `data` pointer. Whichever submitter pops a used entry completes the request
// that owns that head; no reply is parked under a head number, because heads
// are recycled the moment their chain retires and a parked reply would be
// handed to the next request published on the same head.

extern crate alloc;
use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;

use ninep::client::req::Request;
use ninep::err::NpResult;
use ninep::transport::ReplySink;

/// One published chain: its DMA staging and the request it carries.
pub(crate) struct Owner<S> {
    pub staging: S,
    pub req: Arc<Request>,
}

/// Head → owner, from publication until the matching used entry retires.
pub(crate) struct InFlight<S> {
    pending: BTreeMap<u16, Owner<S>>,
}

impl<S> InFlight<S> {
    /// # C: O(1)
    pub const fn new() -> Self { Self { pending: BTreeMap::new() } }

    /// Record `req` as the owner of the chain published at `head`.
    /// # C: O(log N)
    pub fn track(&mut self, head: u16, staging: S, req: Arc<Request>) {
        self.pending.insert(head, Owner { staging, req });
    }

    /// Release the chain `head` to whoever popped its used entry.
    /// # C: O(log N)
    pub fn retire(&mut self, head: u16) -> Option<Owner<S>> { self.pending.remove(&head) }

    /// True while `req` still rides a chain the device may write.
    /// # C: O(N)
    pub fn holds(&self, req: &Arc<Request>) -> bool {
        self.pending.values().any(|o| Arc::ptr_eq(&o.req, req))
    }

    /// Every chain still published, for device teardown. # C: O(N)
    pub fn take_all(&mut self) -> Vec<Owner<S>> {
        core::mem::take(&mut self.pending).into_values().collect()
    }
}

/// Hand a retired chain's reply to the request that owned it and release its
/// staging. `read` copies the reply out of the staging before `free` returns
/// the buffers. A reply nobody can receive (session gone, unreadable frame)
/// fails the request so its submitter stops waiting. # C: O(frame)
pub(crate) fn finish<S>(owner: Owner<S>, read: impl FnOnce(&S) -> NpResult<Vec<u8>>,
                        free: impl FnOnce(S), sink: Option<Arc<dyn ReplySink>>) {
    let Owner { staging, req } = owner;
    let frame = read(&staging);
    free(staging);
    match (frame, sink) {
        (Ok(frame), Some(sink)) => sink.complete(&req, &frame),
        _ => { if !req.is_done() { req.fail(); } }
    }
}
