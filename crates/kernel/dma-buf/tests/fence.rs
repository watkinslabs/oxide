//! Fence lifecycle: one-shot signal, error status, callbacks, seqno order,
//! array completion.

use std::sync::{Arc, atomic::{AtomicUsize, Ordering}};

use dma_buf::{array_create, context_alloc, seqno_is_later, DmaFence};

fn fence(ctx: u64, seqno: u64) -> Arc<DmaFence> { DmaFence::new(ctx, seqno, "test", "line") }

#[test]
fn signal_is_one_shot_with_status_and_timestamp() {
    let f = fence(7, 1);
    assert_eq!(f.status(), 0);
    assert_eq!(f.timestamp_ns(), 0);
    assert!(f.signal_timestamp(55));
    assert!(!f.signal_timestamp(99), "second signal must not re-signal");
    assert_eq!((f.status(), f.timestamp_ns()), (1, 55));
}

#[test]
fn error_set_before_signal_is_the_status() {
    let f = fence(7, 2);
    f.set_error(-5);
    f.signal();
    assert_eq!(f.status(), -5);
    f.set_error(-22);
    assert_eq!(f.status(), -5, "error is fixed once signaled");
}

#[test]
fn callbacks_run_once_and_not_after_signal_or_removal() {
    let f = fence(8, 1);
    let hits = Arc::new(AtomicUsize::new(0));
    let h = hits.clone();
    f.add_callback(move |_| { h.fetch_add(1, Ordering::SeqCst); }).expect("pending fence takes callbacks");
    let h = hits.clone();
    let removed = f.add_callback(move |_| { h.fetch_add(100, Ordering::SeqCst); }).unwrap();
    assert!(f.remove_callback(removed));
    f.signal();
    f.signal();
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    let h = hits.clone();
    assert!(f.add_callback(move |_| { h.fetch_add(1, Ordering::SeqCst); }).is_none());
    assert_eq!(hits.load(Ordering::SeqCst), 1, "a callback on a signaled fence never runs");
}

#[test]
fn seqno_order_wraps_on_32_bit_timelines_only() {
    assert!(seqno_is_later(false, 1, 0xffff_ffff));
    assert!(!seqno_is_later(false, 0xffff_ffff, 1));
    assert!(!seqno_is_later(true, 1, 0xffff_ffff));
    assert!(seqno_is_later(true, 0x1_0000_0000, 0xffff_ffff));
    assert!(!seqno_is_later(false, 5, 5));
}

#[test]
fn context_alloc_reserves_ranges_and_zero_reserves_nothing() {
    let a = context_alloc(4);
    let peek = context_alloc(0);
    let b = context_alloc(1);
    assert!(a >= 1);
    assert!(peek >= a + 4);
    assert_eq!(b, peek, "a zero-sized request reserves nothing");
}

#[test]
fn stub_is_signaled_on_context_zero() {
    let s = DmaFence::stub();
    assert!(s.is_signaled());
    assert_eq!((s.context(), s.seqno(), s.driver_name()), (0, 0, "stub"));
    let p = DmaFence::private_stub(42);
    assert_eq!((p.status(), p.timestamp_ns()), (1, 42));
}

#[test]
fn array_completes_after_every_member_with_first_error() {
    let (a, b) = (fence(10, 1), fence(11, 1));
    let arr = array_create(vec![a.clone(), b.clone()], context_alloc(1), 1);
    assert_eq!(arr.array_members().map(|m| m.len()), Some(2));
    b.set_error(-110);
    b.signal();
    assert!(!arr.is_signaled(), "one member still pending");
    a.signal();
    assert!(arr.is_signaled());
    assert_eq!(arr.status(), -110);
}

#[test]
fn array_of_signaled_members_is_born_signaled() {
    let a = fence(12, 1);
    a.signal();
    let arr = array_create(vec![a], context_alloc(1), 1);
    assert_eq!(arr.status(), 1);
}
