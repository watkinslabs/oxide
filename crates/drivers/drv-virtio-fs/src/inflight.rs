// Descriptor-chain ownership: which FUSE request rides which virtqueue head.
//
// The request is the chain's token, as with Linux's virtqueue `data` pointer.
// Whichever submitter pops a used entry completes the request that owns that
// chain; no reply is parked under a head number, because heads are recycled
// the moment their chain retires and a parked reply would be handed to the
// next request published on the same head.

extern crate alloc;
use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;

use fuse_transport::FuseReplySink;

/// A published chain's place: virtio queue index plus head. Queue indices are
/// distinct across the hiprio and request queues, so the pair names one chain.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub(crate) struct ChainKey { pub queue: u16, pub head: u16 }

/// One published chain: its DMA staging and the request it carries.
pub(crate) struct Owner<S> {
    pub staging: S,
    /// `fuse_in_header.unique` of the request awaiting a reply; `None` for a
    /// FORGET, which expects none.
    pub unique: Option<u64>,
    /// Publication sequence number: what a submitter waits on, since a head
    /// can be republished by someone else before that submitter looks again.
    pub seq: u64,
}

/// Chain → owner, from publication until the matching used entry retires.
pub(crate) struct InFlight<S> {
    pending: BTreeMap<ChainKey, Owner<S>>,
    next_seq: u64,
}

impl<S> InFlight<S> {
    /// # C: O(1)
    pub const fn new() -> Self { Self { pending: BTreeMap::new(), next_seq: 0 } }

    /// Record the owner of the chain published at `key`; returns the sequence
    /// number its submitter waits on. # C: O(log N)
    pub fn track(&mut self, key: ChainKey, staging: S, unique: Option<u64>) -> u64 {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        self.pending.insert(key, Owner { staging, unique, seq });
        seq
    }

    /// Release the chain at `key` to whoever popped its used entry.
    /// # C: O(log N)
    pub fn retire(&mut self, key: ChainKey) -> Option<Owner<S>> { self.pending.remove(&key) }

    /// True while the publication `seq` still rides a chain the device may
    /// write. # C: O(N)
    pub fn holds(&self, seq: u64) -> bool { self.pending.values().any(|o| o.seq == seq) }

    /// Every chain still published, for device teardown. # C: O(N)
    pub fn take_all(&mut self) -> Vec<Owner<S>> {
        core::mem::take(&mut self.pending).into_values().collect()
    }
}

/// Hand a retired chain's reply to the request that owned it and release its
/// staging. `read` copies the reply out of the staging before `free` returns
/// the buffers; `None` from it is an unreadable reply, which fails the owner.
/// A FORGET owns no reply and only frees. # C: O(frame)
pub(crate) fn finish<S>(owner: Owner<S>, read: impl FnOnce(&S) -> Option<Vec<u8>>,
                        free: impl FnOnce(S), sink: Option<Arc<dyn FuseReplySink>>) {
    let Owner { staging, unique, .. } = owner;
    let frame = unique.and_then(|_| read(&staging));
    free(staging);
    if let (Some(unique), Some(sink)) = (unique, sink) { sink.complete(unique, frame.as_deref()); }
}
