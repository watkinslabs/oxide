//! Array fence: completes once every member completed; carries the first
//! member error observed.

use alloc::{sync::Arc, vec::Vec};
use core::sync::atomic::{AtomicI32, AtomicUsize, Ordering};

use crate::chain::UNBOUND_TIMELINE;
use crate::fence::{ArrayData, Callback, DmaFence, Kind};

/// Driver name of an array fence.
pub(crate) const ARRAY_DRIVER: &str = "dma_fence_array";

/// Fence over `fences` on (`context`, `seqno`). # C: O(members)
pub fn array_create(fences: Vec<Arc<DmaFence>>, context: u64, seqno: u64) -> Arc<DmaFence> {
    let n = fences.len();
    let array = Arc::new(DmaFence::build(context, seqno, false, ARRAY_DRIVER, UNBOUND_TIMELINE,
        Kind::Array(ArrayData { fences, pending: AtomicUsize::new(n), error: AtomicI32::new(0) })));
    let Kind::Array(a) = &array.kind else { return array };
    let mut done = n == 0;
    for member in a.fences.iter() {
        if member.add_edge(Callback::ArrayMember(Arc::downgrade(&array))) { continue; }
        let status = member.status();
        if status < 0 { let _ = a.error.compare_exchange(0, status, Ordering::AcqRel, Ordering::Acquire); }
        if a.pending.fetch_sub(1, Ordering::AcqRel) == 1 { done = true; }
    }
    if done {
        array.set_error(a.error.load(Ordering::Acquire));
        array.signal();
    }
    array
}
