//! Any-context publication of a reserved node, before pool placement.
use core::{ptr, sync::atomic::{AtomicPtr, AtomicUsize, Ordering}};

use super::queue::place_reserved;
use softirq::Slot::WorkqueueHandoff;

static HEAD: AtomicPtr<IncomingLink> = AtomicPtr::new(ptr::null_mut());

pub(super) struct IncomingLink {
    next: AtomicPtr<IncomingLink>,
    preferred_cpu: AtomicUsize,
    owned: bool,
}

impl IncomingLink {
    /// Reserve incoming-list storage with the work item. # C: O(1)
    pub(super) const fn new(owned: bool) -> Self {
        Self { next: AtomicPtr::new(ptr::null_mut()), preferred_cpu: AtomicUsize::new(0), owned }
    }
}

/// Register pool placement and kick any publication that preceded registration.
/// # C: O(1)
pub(super) fn install() {
    softirq::set_handler(WorkqueueHandoff, place);
    if !HEAD.load(Ordering::Acquire).is_null() { softirq::raise_process(WorkqueueHandoff); }
}

/// Publish one exclusively claimed link from any execution context.
/// # Safety
/// The link is a live first field of the matching reserved work type. Its
/// owner transfers liveness through placement and does not publish it twice.
/// # C: O(1) uncontended, retries on concurrent publications
pub(super) unsafe fn push(node: *mut IncomingLink, cpu: usize) {
    node.expose_provenance();
    // SAFETY: the producer owns the unpublished link.
    unsafe { (*node).preferred_cpu.store(cpu, Ordering::Relaxed); }
    let mut head = HEAD.load(Ordering::Relaxed);
    loop {
        // SAFETY: a failed CAS leaves the link exclusively with the producer.
        unsafe { (*node).next.store(head, Ordering::Relaxed); }
        match HEAD.compare_exchange_weak(head, node, Ordering::Release, Ordering::Relaxed) {
            Ok(_) => break,
            Err(actual) => head = actual,
        }
    }
    if head.is_null() { softirq::raise_process(WorkqueueHandoff); }
}

fn place() {
    let mut node = HEAD.swap(ptr::null_mut(), Ordering::Acquire);
    let mut ordered = ptr::null_mut();
    // Reverse only the detached links. An address saved by a producer can
    // outlive an earlier one-shot allocation at that address. Each publisher
    // exposed its live node before the CAS, so recover its provenance here.
    while !node.is_null() {
        node = ptr::with_exposed_provenance_mut(node.addr());
        // SAFETY: the detached batch retains every entry until placement.
        let next = unsafe { (*node).next.swap(ordered, Ordering::Relaxed) };
        ordered = node;
        node = next;
    }
    while !ordered.is_null() {
        let node = ordered;
        // SAFETY: this drainer owns the node until placement transfers it to
        // an active pool. Read every field before the worker can release it.
        unsafe {
            ordered = (*node).next.swap(ptr::null_mut(), Ordering::Relaxed);
            place_reserved(node, (*node).owned, (*node).preferred_cpu.load(Ordering::Relaxed));
        }
    }
}
