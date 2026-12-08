// Chain ownership: a used entry completes the request that rode its head,
// whichever submitter pops it, and a recycled head carries nothing stale.

extern crate alloc;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::cell::RefCell;

use ninep::client::req::{ReqStatus, Request};
use ninep::transport::ReplySink;

use crate::inflight::{finish, InFlight};

/// The client's half of `ReplySink`, reduced to the completion it performs.
struct Sink;
impl ReplySink for Sink {
    fn deliver(&self, _frame: &[u8]) { unreachable!("virtio completes by chain, not by tag") }
    fn complete(&self, req: &Arc<Request>, frame: &[u8]) { req.complete(frame); }
    fn disconnect(&self) {}
}

/// Staging stand-in: the reply bytes the device wrote into this chain.
struct Staging(Vec<u8>);

fn sent(tag: u16) -> Arc<Request> {
    let r = Arc::new(Request::new(tag, 116, Vec::new()));
    r.set_status(ReqStatus::Sent);
    r
}

fn reap(inf: &mut InFlight<Staging>, head: u16, freed: &RefCell<u32>, sink: bool) {
    let owner = inf.retire(head).expect("used head has an owner");
    let sink: Option<Arc<dyn ReplySink>> = if sink { Some(Arc::new(Sink)) } else { None };
    finish(owner, |s| Ok(s.0.clone()), |_| *freed.borrow_mut() += 1, sink);
}

#[test]
fn a_reply_popped_by_another_submitter_completes_its_owner() {
    let freed = RefCell::new(0);
    let mut inf = InFlight::new();
    let (a, b) = (sent(1), sent(2));
    inf.track(3, Staging(vec![0xA]), a.clone());
    inf.track(5, Staging(vec![0xB]), b.clone());
    // B's submitter retires A's chain first.
    reap(&mut inf, 3, &freed, true);
    assert_eq!(a.status(), ReqStatus::Received);
    assert_eq!(*a.rc.lock(), vec![0xA]);
    assert!(!b.is_done());
    assert!(!inf.holds(&a) && inf.holds(&b));
    assert_eq!(*freed.borrow(), 1);
}

#[test]
fn a_recycled_head_never_hands_the_previous_reply_to_the_next_request() {
    let freed = RefCell::new(0);
    let mut inf = InFlight::new();
    let a = sent(1);
    inf.track(3, Staging(vec![0xA]), a.clone());
    reap(&mut inf, 3, &freed, true);
    // The ring hands the freed head straight back to the next publication.
    let c = sent(7);
    inf.track(3, Staging(vec![0xC]), c.clone());
    assert!(!c.is_done(), "nothing may complete C before its own chain retires");
    reap(&mut inf, 3, &freed, true);
    assert_eq!(*c.rc.lock(), vec![0xC]);
    assert_eq!(*a.rc.lock(), vec![0xA]);
}

#[test]
fn a_late_reply_for_a_flushed_request_is_discarded_and_its_staging_freed() {
    let freed = RefCell::new(0);
    let mut inf = InFlight::new();
    let a = sent(1);
    inf.track(4, Staging(vec![0xA]), a.clone());
    assert!(inf.holds(&a), "an unretired chain must be flushed, not released");
    a.set_status(ReqStatus::Flushed);
    reap(&mut inf, 4, &freed, true);
    assert_eq!(a.status(), ReqStatus::Flushed);
    assert!(a.rc.lock().is_empty());
    assert_eq!(*freed.borrow(), 1);
}

#[test]
fn a_reply_with_no_session_fails_its_request_so_the_submitter_stops_waiting() {
    let freed = RefCell::new(0);
    let mut inf = InFlight::new();
    let a = sent(1);
    inf.track(2, Staging(vec![0xA]), a.clone());
    reap(&mut inf, 2, &freed, false);
    assert_eq!(a.status(), ReqStatus::Errored);
    assert_eq!(*freed.borrow(), 1);
}

#[test]
fn teardown_returns_every_published_chain() {
    let mut inf = InFlight::new();
    inf.track(1, Staging(vec![]), sent(1));
    inf.track(2, Staging(vec![]), sent(2));
    assert_eq!(inf.take_all().len(), 2);
    assert!(inf.take_all().is_empty());
}
