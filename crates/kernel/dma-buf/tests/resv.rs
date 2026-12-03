//! Reservation object: usage filtering, same-context replacement, signaled
//! slot reuse, singleton export.

use std::sync::Arc;

use dma_buf::{DmaFence, FenceWait, Resv, ResvUsage};

fn fence(ctx: u64, seqno: u64) -> Arc<DmaFence> { DmaFence::new(ctx, seqno, "test", "line") }

#[test]
fn a_query_sees_its_usage_and_every_stronger_one() {
    let r = Resv::new();
    let (w, rd, bk) = (fence(1, 1), fence(2, 1), fence(3, 1));
    r.add_fence(w.clone(), ResvUsage::Write);
    r.add_fence(rd.clone(), ResvUsage::Read);
    r.add_fence(bk.clone(), ResvUsage::Bookkeep);
    assert_eq!(r.fences(ResvUsage::Kernel).len(), 0);
    assert_eq!(r.fences(ResvUsage::Write).len(), 1);
    assert_eq!(r.fences(ResvUsage::Read).len(), 2);
    assert_eq!(r.fences(ResvUsage::Bookkeep).len(), 3);
    assert!(!r.test_signaled(ResvUsage::Read));
    w.signal();
    rd.signal();
    assert!(r.test_signaled(ResvUsage::Read), "bookkeep fences do not block a read query");
    assert!(!r.test_signaled(ResvUsage::Bookkeep));
    assert_eq!(r.wait(ResvUsage::Read, false, 0), FenceWait::Signaled);
}

#[test]
fn a_later_fence_of_one_context_replaces_the_earlier() {
    let r = Resv::new();
    r.add_fence(fence(5, 1), ResvUsage::Write);
    r.add_fence(fence(5, 2), ResvUsage::Write);
    assert_eq!(r.fences(ResvUsage::Read).len(), 1);
    assert_eq!(r.fences(ResvUsage::Read)[0].seqno(), 2);
    // A stronger usage is never downgraded by replacement.
    r.add_fence(fence(5, 3), ResvUsage::Read);
    assert_eq!(r.fences(ResvUsage::Read).len(), 2);
}

#[test]
fn a_signaled_slot_is_reused_and_singleton_merges_pending() {
    let r = Resv::new();
    let a = fence(7, 1);
    r.add_fence(a.clone(), ResvUsage::Write);
    a.signal();
    r.add_fence(fence(8, 1), ResvUsage::Write);
    r.add_fence(fence(9, 1), ResvUsage::Write);
    assert_eq!(r.fences(ResvUsage::Write).len(), 2);
    let one = r.singleton(ResvUsage::Write);
    assert!(!one.is_signaled());
    assert_eq!(one.array_members().map(|m| m.len()), Some(2));
    assert!(Resv::new().singleton(ResvUsage::Read).is_signaled(), "empty resv exports a signaled fence");
}
