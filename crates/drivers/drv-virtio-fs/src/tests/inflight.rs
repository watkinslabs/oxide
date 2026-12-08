// Chain ownership: a used entry completes the request that rode its chain,
// whichever submitter pops it, and a recycled head carries nothing stale.

extern crate alloc;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::cell::RefCell;

use fuse_transport::FuseReplySink;
use sync::{Spinlock, TaskList as TestLock};

use crate::inflight::{finish, ChainKey, InFlight};

/// The connection's half of the seam, reduced to the completions it records.
struct Sink(Spinlock<Vec<(u64, Option<Vec<u8>>)>, TestLock>);
impl FuseReplySink for Sink {
    fn deliver(&self, _frame: &[u8]) { unreachable!("virtio completes by chain, not by unique") }
    fn complete(&self, unique: u64, frame: Option<&[u8]>) { self.0.lock().push((unique, frame.map(<[u8]>::to_vec))); }
    fn disconnect(&self) {}
}

fn sink() -> Arc<Sink> { Arc::new(Sink(Spinlock::new(Vec::new()))) }

/// Staging stand-in: the reply bytes the device wrote into this chain, or
/// `None` for a reply the transport cannot read.
struct Staging(Option<Vec<u8>>);

const REQ: u16 = 1;
const OTHER_REQ: u16 = 2;
const HIPRIO: u16 = 0;

fn key(queue: u16, head: u16) -> ChainKey { ChainKey { queue, head } }

fn reap(inf: &mut InFlight<Staging>, k: ChainKey, freed: &RefCell<u32>, sink: &Arc<Sink>) {
    let owner = inf.retire(k).expect("used head has an owner");
    let sink: Arc<dyn FuseReplySink> = sink.clone();
    finish(owner, |s| s.0.clone(), |_| *freed.borrow_mut() += 1, Some(sink));
}

#[test]
fn a_reply_popped_by_another_submitter_completes_its_owner() {
    let (freed, sink) = (RefCell::new(0), sink());
    let mut inf = InFlight::new();
    let a = inf.track(key(REQ, 3), Staging(Some(vec![0xA])), Some(10));
    let b = inf.track(key(REQ, 5), Staging(Some(vec![0xB])), Some(11));
    // B's submitter retires A's chain first.
    reap(&mut inf, key(REQ, 3), &freed, &sink);
    assert_eq!(*sink.0.lock(), vec![(10, Some(vec![0xA]))]);
    assert!(!inf.holds(a) && inf.holds(b), "A's submitter sees its chain retired");
    assert_eq!(*freed.borrow(), 1);
}

#[test]
fn a_recycled_head_never_hands_the_previous_reply_to_the_next_request() {
    let (freed, sink) = (RefCell::new(0), sink());
    let mut inf = InFlight::new();
    let a = inf.track(key(REQ, 3), Staging(Some(vec![0xA])), Some(10));
    reap(&mut inf, key(REQ, 3), &freed, &sink);
    // The ring hands the freed head straight back to the next publication.
    let c = inf.track(key(REQ, 3), Staging(Some(vec![0xC])), Some(12));
    assert!(!inf.holds(a), "A's submitter must not wait on C's chain");
    assert!(inf.holds(c), "nothing may complete C before its own chain retires");
    reap(&mut inf, key(REQ, 3), &freed, &sink);
    assert_eq!(*sink.0.lock(), vec![(10, Some(vec![0xA])), (12, Some(vec![0xC]))]);
}

#[test]
fn queues_with_the_same_head_are_distinct_chains() {
    let (freed, sink) = (RefCell::new(0), sink());
    let mut inf = InFlight::new();
    inf.track(key(REQ, 4), Staging(Some(vec![1])), Some(20));
    inf.track(key(OTHER_REQ, 4), Staging(Some(vec![2])), Some(21));
    let forget = inf.track(key(HIPRIO, 4), Staging(None), None);
    reap(&mut inf, key(OTHER_REQ, 4), &freed, &sink);
    reap(&mut inf, key(HIPRIO, 4), &freed, &sink);
    assert_eq!(*sink.0.lock(), vec![(21, Some(vec![2]))], "a FORGET completes nobody");
    assert!(!inf.holds(forget));
    assert_eq!(*freed.borrow(), 2);
}

#[test]
fn an_unreadable_reply_fails_its_owner_instead_of_stranding_it() {
    let (freed, sink) = (RefCell::new(0), sink());
    let mut inf = InFlight::new();
    inf.track(key(REQ, 2), Staging(None), Some(30));
    reap(&mut inf, key(REQ, 2), &freed, &sink);
    assert_eq!(*sink.0.lock(), vec![(30, None)]);
    assert_eq!(*freed.borrow(), 1);
}

#[test]
fn teardown_returns_every_published_chain() {
    let mut inf = InFlight::new();
    inf.track(key(REQ, 1), Staging(None), Some(1));
    inf.track(key(HIPRIO, 1), Staging(None), None);
    assert_eq!(inf.take_all().len(), 2);
    assert!(inf.take_all().is_empty());
}
