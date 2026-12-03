//! Container flattening and merge (`dma_fence_unwrap` shape): chains are
//! walked point by point, arrays expand to their members.

use alloc::{sync::Arc, vec::Vec};

use crate::chain::{chain_walk, contained};
use crate::{array_create, context_alloc, DmaFence};

/// Leaf fences under `head`, in walk order. # C: O(points + members)
pub fn unwrap(head: &Arc<DmaFence>) -> Vec<Arc<DmaFence>> {
    let mut out = Vec::new();
    let mut cursor = Some(Arc::clone(head));
    while let Some(link) = cursor {
        let leaf = contained(&link);
        match leaf.array_members() {
            Some(members) => out.extend(members.iter().cloned()),
            None => out.push(leaf),
        }
        cursor = chain_walk(&link);
    }
    out
}

/// One fence that signals when every leaf of `fences` signaled. Signaled
/// leaves drop out; one context keeps only its latest leaf. No pending leaf
/// yields a fresh signaled fence stamped with the latest leaf timestamp;
/// one pending leaf is returned as is. # C: O(n log n) leaves
pub fn unwrap_merge(fences: &[Arc<DmaFence>]) -> Arc<DmaFence> {
    let mut pending = Vec::new();
    let mut timestamp = 0u64;
    for f in fences {
        for leaf in unwrap(f) {
            if leaf.is_signaled() { timestamp = timestamp.max(leaf.timestamp_ns()); }
            else { pending.push(leaf); }
        }
    }
    dedup(&mut pending);
    match pending.len() {
        0 => DmaFence::private_stub(timestamp),
        1 => pending.pop().unwrap_or_else(|| DmaFence::private_stub(timestamp)),
        _ => array_create(pending, context_alloc(1), 1),
    }
}

/// Sort by context with the latest fence of a context first, then keep one
/// fence per context. # C: O(n log n)
fn dedup(fences: &mut Vec<Arc<DmaFence>>) {
    fences.sort_by(|a, b| a.context().cmp(&b.context()).then_with(|| {
        if b.is_later(a) { core::cmp::Ordering::Greater }
        else if a.is_later(b) { core::cmp::Ordering::Less }
        else { core::cmp::Ordering::Equal }
    }));
    fences.dedup_by(|later, kept| later.context() == kept.context());
}
