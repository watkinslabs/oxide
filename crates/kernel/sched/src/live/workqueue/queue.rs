//! One FIFO for pool-owned entries and caller-reserved work.
use alloc::boxed::Box;
use core::{cell::UnsafeCell, sync::atomic::{AtomicU8, Ordering}};
use super::incoming::IncomingLink;
use super::pool::{self, Work, WorkFn, WORK_CAPACITY};

const PENDING: u8 = 1;
const RUNNING: u8 = 2;

/// A preallocated work item. Repeated submissions coalesce while pending;
/// submission during execution schedules one subsequent invocation.
#[repr(C)]
pub struct StaticWork {
    incoming: IncomingLink,
    func: WorkFn,
    arg: usize,
    state: AtomicU8,
    next: UnsafeCell<Option<Link>>,
}

// SAFETY: the incoming list transfers a PENDING node to exactly one pool.
// Only the locked pool may access its non-atomic FIFO link. Evacuation
// unlinks before republishing. Running items have no linked node and cannot
// be enqueued again until their current callback finishes.
unsafe impl Sync for StaticWork {}

impl StaticWork {
    /// Reserve an item without allocating. # C: O(1)
    pub const fn new(func: WorkFn, arg: usize) -> Self {
        Self { func, arg, state: AtomicU8::new(0), incoming: IncomingLink::new(false), next: UnsafeCell::new(None) }
    }

    /// Schedule from any context, including while holding a driver spinlock.
    /// # C: O(1) uncontended, retries on concurrent incoming publications
    pub fn schedule(&'static self) { self.schedule_on(pool::this_cpu()); }

    /// Coalesce or publish for process-context placement. # C: O(1) uncontended, retries on CAS contention
    pub(super) fn schedule_on(&'static self, cpu: usize) {
        if self.state.fetch_or(PENDING, Ordering::AcqRel) == 0 {
            // SAFETY: the static link is live forever and only the idle winner publishes.
            unsafe { super::incoming::push(core::ptr::from_ref(self).cast_mut().cast::<IncomingLink>(), cpu); }
        }
    }

    /// Place this claimed node on an active worker pool. # C: O(CPUs) worst case
    pub(super) fn submit(&'static self, cpu: usize) {
        let work = Work { func: self.func, arg: self.arg, reserved: Some(Reservation::Static(self)) };
        assert!(pool::enqueue_placed(cpu, work), "reserved work requires an active worker pool");
    }

    /// Claim the pending node for this invocation. # C: O(1)
    pub(super) fn begin(&self) {
        let old = self.state.swap(RUNNING, Ordering::AcqRel);
        debug_assert_eq!(old, PENDING);
    }

    /// Publish completion and place an outstanding rearm. # C: O(1) on an active target, O(CPUs) when redirected
    pub(super) fn finish(&'static self, cpu: usize) {
        if self.state.fetch_and(!RUNNING, Ordering::AcqRel) & PENDING != 0 { self.submit(cpu); }
    }
}

/// Storage reserved by a submitter before an asynchronous operation starts.
/// Consuming the reservation gives its callback one FIFO entry even at capacity.
pub struct OneShotWork(Box<OwnedEntry>);

#[repr(C)]
struct OwnedEntry {
    incoming: IncomingLink,
    func: WorkFn,
    arg: usize,
    next: Option<Link>,
}

impl OneShotWork {
    /// Allocate in process context, before handing work to a device. # C: O(1)
    pub fn new(func: WorkFn) -> Self {
        Self(Box::new(OwnedEntry { incoming: IncomingLink::new(true), func, arg: 0, next: None }))
    }

    /// Transfer the reserved entry to the calling CPU's process-context workers.
    /// # C: O(1) on an active CPU, O(CPUs) during hotplug
    pub fn schedule(self, arg: usize) { self.schedule_on(pool::this_cpu(), arg); }

    /// Publish the caller-owned link for placement on its preferred CPU. # C: O(CAS retries)
    pub(super) fn schedule_on(mut self, cpu: usize, arg: usize) {
        self.0.arg = arg;
        let node = Box::into_raw(self.0).cast::<IncomingLink>();
        // SAFETY: this consumes the unique Box. IncomingLink is its first field.
        unsafe { super::incoming::push(node, cpu); }
    }
}

/// # Safety
/// The drainer owns this detached link until placement. Both work types are
/// repr(C) with the permanent kind recorded in their first field.
/// # C: O(CPUs) worst case
pub(super) unsafe fn place_reserved(node: *mut IncomingLink, owned: bool, cpu: usize) {
    if owned {
        let addr = node as usize;
        let work = Work { func: run_owned, arg: addr, reserved: Some(Reservation::Owned(addr)) };
        assert!(pool::enqueue_placed(cpu, work), "reserved work requires an active worker pool");
    } else {
        // SAFETY: a static link can only have been published by schedule_on.
        unsafe { (&*node.cast::<StaticWork>()).submit(cpu); }
    }
}

fn run_owned(addr: usize) {
    // SAFETY: scheduling transferred the Box to one FIFO. A worker unlinks
    // the entry before invoking it, including after CPU evacuation.
    let entry = unsafe { Box::from_raw(addr as *mut OwnedEntry) };
    let (func, arg) = (entry.func, entry.arg);
    drop(entry);
    func(arg);
}

#[derive(Clone, Copy)]
pub(super) enum Reservation { Static(&'static StaticWork), Owned(usize) }

#[derive(Clone, Copy)]
enum Link { Slot(usize), Reserved(Reservation) }

#[derive(Clone, Copy)]
struct Slot { work: Option<Work>, next: Option<Link> }

pub(super) struct Ring {
    slots: [Slot; WORK_CAPACITY],
    free: u64,
    head: Option<Link>,
    tail: Option<Link>,
    pub(super) len: usize,
    pub(super) dropped: u64,
}

impl Ring {
    /// Initialize the fixed pool slots and empty FIFO. # C: O(WORK_CAPACITY)
    pub(super) const fn new() -> Self {
        assert!(WORK_CAPACITY == u64::BITS as usize);
        Self { slots: [Slot { work: None, next: None }; WORK_CAPACITY], free: u64::MAX,
            head: None, tail: None, len: 0, dropped: 0 }
    }

    fn link(&mut self, work: Work) -> Option<Link> {
        if let Some(node) = work.reserved { return Some(Link::Reserved(node)); }
        if self.free == 0 {
            self.dropped += 1;
            return None;
        }
        let index = self.free.trailing_zeros() as usize;
        self.free &= !(1 << index);
        self.slots[index].work = Some(work);
        Some(Link::Slot(index))
    }

    fn next(&mut self, link: Link) -> &mut Option<Link> {
        match link {
            Link::Slot(index) => &mut self.slots[index].next,
            // SAFETY: the exclusive pool guard owns this linked node.
            Link::Reserved(Reservation::Static(node)) => unsafe { &mut *node.next.get() },
            // SAFETY: the FIFO owns the Box until pop transfers it to the worker.
            Link::Reserved(Reservation::Owned(addr)) => unsafe { &mut (*(addr as *mut OwnedEntry)).next },
        }
    }

    /// Append using a reserved link or a free pool slot. # C: O(1)
    pub(super) fn push(&mut self, work: Work) -> bool {
        let Some(link) = self.link(work) else { return false; };
        if let Some(tail) = self.tail { *self.next(tail) = Some(link); }
        else { self.head = Some(link); }
        self.tail = Some(link);
        self.len += 1;
        true
    }

    /// Restore a dequeued item at the head. # C: O(1)
    pub(super) fn push_front(&mut self, work: Work) -> bool {
        let Some(link) = self.link(work) else { return false; };
        *self.next(link) = self.head;
        self.head = Some(link);
        if self.tail.is_none() { self.tail = Some(link); }
        self.len += 1;
        true
    }

    /// Unlink the head and return its pool slot if applicable. # C: O(1)
    pub(super) fn pop(&mut self) -> Option<Work> {
        let link = self.head?;
        self.head = self.next(link).take();
        if self.head.is_none() { self.tail = None; }
        self.len -= 1;
        match link {
            Link::Reserved(Reservation::Static(node)) => Some(Work {
                func: node.func, arg: node.arg, reserved: Some(Reservation::Static(node)),
            }),
            Link::Reserved(Reservation::Owned(addr)) => Some(Work {
                func: run_owned, arg: addr, reserved: Some(Reservation::Owned(addr)),
            }),
            Link::Slot(index) => {
                self.free |= 1 << index;
                self.slots[index].work.take()
            }
        }
    }
}
