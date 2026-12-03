//! Merge and flatten: dedup per context keeps the later fence; signaled
//! leaves drop out; container shapes flatten to leaves.

use std::sync::Arc;

use dma_buf::{array_create, chain_create, context_alloc, unwrap, unwrap_merge, DmaFence};

fn fence(ctx: u64, seqno: u64) -> Arc<DmaFence> { DmaFence::new(ctx, seqno, "test", "line") }

#[test]
fn one_pending_leaf_is_returned_itself() {
    let a = fence(context_alloc(1), 1);
    let done = fence(context_alloc(1), 1);
    done.signal();
    let m = unwrap_merge(&[a.clone(), done]);
    assert!(Arc::ptr_eq(&m, &a));
}

#[test]
fn same_context_keeps_only_the_later_fence() {
    let ctx = context_alloc(1);
    let (early, late) = (fence(ctx, 3), fence(ctx, 4));
    let m = unwrap_merge(&[early, late.clone()]);
    assert!(Arc::ptr_eq(&m, &late));
    let m = unwrap_merge(&[late.clone(), fence(ctx, 2)]);
    assert!(Arc::ptr_eq(&m, &late), "argument order does not matter");
}

#[test]
fn distinct_contexts_merge_into_an_array() {
    let (a, b) = (fence(context_alloc(1), 1), fence(context_alloc(1), 1));
    let m = unwrap_merge(&[a.clone(), b.clone()]);
    let members = m.array_members().expect("two contexts make an array");
    assert_eq!(members.len(), 2);
    assert_eq!(m.driver_name(), "dma_fence_array");
    a.signal();
    assert!(!m.is_signaled());
    b.signal();
    assert!(m.is_signaled());
}

#[test]
fn all_signaled_yields_a_stub_with_the_latest_timestamp() {
    let (a, b) = (fence(context_alloc(1), 1), fence(context_alloc(1), 1));
    a.signal_timestamp(10);
    b.signal_timestamp(30);
    let m = unwrap_merge(&[a, b]);
    assert_eq!((m.context(), m.status(), m.timestamp_ns()), (0, 1, 30));
}

#[test]
fn unwrap_flattens_chains_of_arrays() {
    let (a, b, c) = (fence(context_alloc(1), 1), fence(context_alloc(1), 1), fence(context_alloc(1), 1));
    let arr = array_create(vec![a.clone(), b.clone()], context_alloc(1), 1);
    let p1 = chain_create(None, arr, 1);
    let p2 = chain_create(Some(p1), c.clone(), 2);
    let leaves = unwrap(&p2);
    assert_eq!(leaves.len(), 3);
    assert!(Arc::ptr_eq(&leaves[0], &c));
    assert!(Arc::ptr_eq(&leaves[1], &a) && Arc::ptr_eq(&leaves[2], &b));
}
