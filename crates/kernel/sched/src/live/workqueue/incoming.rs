//! Any-context publication of a claimed static node, before pool placement.
use core::{ptr, sync::atomic::{AtomicPtr, AtomicUsize, Ordering}};

use super::queue::StaticWork;
use softirq::Slot::WorkqueueHandoff;

static HEAD: AtomicPtr<StaticWork> = AtomicPtr::new(ptr::null_mut());

pub(super) struct IncomingLink {
    next: AtomicPtr<StaticWork>,
    preferred_cpu: AtomicUsize,
}

impl IncomingLink {
    /// Reserve incoming-list storage with the work item. # C: O(1)
    pub(super) const fn new() -> Self {
        Self { next: AtomicPtr::new(ptr::null_mut()), preferred_cpu: AtomicUsize::new(0) }
    }
}

/// Register pool placement and kick any publication that preceded registration.
/// # C: O(1)
pub(super) fn install() {
    softirq::set_handler(WorkqueueHandoff, place);
    if !HEAD.load(Ordering::Acquire).is_null() { softirq::raise_process(WorkqueueHandoff); }
}

/// The IDLE→PENDING winner owns this node until the head CAS publishes it.
/// # C: O(1) uncontended, retries on concurrent publications
pub(super) fn push(work: &'static StaticWork, cpu: usize) {
    work.incoming.preferred_cpu.store(cpu, Ordering::Relaxed);
    let node = ptr::from_ref(work).cast_mut();
    let mut head = HEAD.load(Ordering::Relaxed);
    loop {
        work.incoming.next.store(head, Ordering::Relaxed);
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
    // Restore publication order within this batch. Only this drainer owns its
    // links: PENDING stays set until begin() in the eventual kworker.
    while !node.is_null() {
        // SAFETY: HEAD contains only static work addresses published by push.
        let work = unsafe { &*node };
        let next = work.incoming.next.swap(ordered, Ordering::Relaxed);
        ordered = node;
        node = next;
    }
    while !ordered.is_null() {
        // SAFETY: reversing the detached batch preserves its static addresses.
        let work = unsafe { &*ordered };
        ordered = work.incoming.next.swap(ptr::null_mut(), Ordering::Relaxed);
        // Placement pins a currently active CPU. Staged nodes never pin the
        // preferred CPU across hotplug, and no callback runs in this handoff.
        work.submit(work.incoming.preferred_cpu.load(Ordering::Relaxed));
    }
}
