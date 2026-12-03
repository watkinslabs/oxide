//! Timeline points: context continuation, completion order, point lookup,
//! and bounded stack use for long timelines.

use std::sync::Arc;

use dma_buf::{chain_create, chain_find_seqno, ChainPoint, DmaFence};

fn fence() -> Arc<DmaFence> { DmaFence::new(dma_buf::context_alloc(1), 1, "test", "line") }

fn timeline(n: u64) -> (Arc<DmaFence>, Vec<Arc<DmaFence>>) {
    let mut head: Option<Arc<DmaFence>> = None;
    let mut fences = Vec::new();
    for point in 1..=n {
        let f = fence();
        head = Some(chain_create(head, f.clone(), point));
        fences.push(f);
    }
    (head.unwrap(), fences)
}

#[test]
fn later_point_continues_the_context_earlier_point_opens_one() {
    let p1 = chain_create(None, fence(), 5);
    let p2 = chain_create(Some(p1.clone()), fence(), 9);
    assert_eq!(p2.context(), p1.context());
    assert_eq!(p2.seqno(), 9);
    let p3 = chain_create(Some(p2.clone()), fence(), 3);
    assert_ne!(p3.context(), p2.context(), "an unordered point opens a new context");
    assert_eq!(p3.seqno(), 9, "seqno raised to the previous point");
    assert!(p3.seqno64());
}

#[test]
fn point_signals_only_after_every_earlier_point() {
    let (head, fences) = timeline(3);
    fences[2].signal();
    assert!(!head.is_signaled());
    fences[0].signal();
    assert!(!head.is_signaled());
    fences[1].signal();
    assert!(head.is_signaled());
}

#[test]
fn chain_over_signaled_fences_is_born_signaled() {
    let f = fence();
    f.signal();
    assert!(chain_create(None, f, 1).is_signaled());
}

#[test]
fn find_seqno_selects_the_covering_point() {
    let (head, _fences) = timeline(5);
    match chain_find_seqno(head.clone(), 3) {
        ChainPoint::Fence(Some(p)) => assert_eq!(p.seqno(), 3),
        _ => panic!("point 3 is submitted"),
    }
    assert!(matches!(chain_find_seqno(head.clone(), 6), ChainPoint::NotSubmitted));
    match chain_find_seqno(head.clone(), 0) {
        ChainPoint::Fence(Some(p)) => assert!(Arc::ptr_eq(&p, &head)),
        _ => panic!("point 0 is the head"),
    }
    assert!(matches!(chain_find_seqno(fence(), 1), ChainPoint::NotSubmitted), "a plain fence has no points");
}

#[test]
fn signaled_points_are_collected_by_lookup() {
    let (head, fences) = timeline(4);
    for f in &fences[..2] { f.signal(); }
    match chain_find_seqno(head.clone(), 1) {
        ChainPoint::Fence(None) => {}
        ChainPoint::Fence(Some(p)) => panic!("point {} should have been collected", p.seqno()),
        ChainPoint::NotSubmitted => panic!("point 1 was submitted"),
    }
}

#[test]
fn reverse_signal_order_completes_every_point() {
    let (head, fences) = timeline(300);
    for f in fences.iter().rev() { f.signal(); }
    assert!(head.is_signaled());
}

#[test]
fn dropping_a_long_timeline_does_not_recurse() {
    let (head, fences) = timeline(200_000);
    for f in &fences { f.signal(); }
    drop(fences);
    drop(head);
}

#[test]
fn dropping_a_long_pending_timeline_does_not_recurse() {
    let (head, fences) = timeline(200_000);
    drop(head);
    drop(fences);
}
