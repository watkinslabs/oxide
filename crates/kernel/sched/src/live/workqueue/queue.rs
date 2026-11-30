//! One FIFO for pool-owned entries and caller-reserved work.
use core::{cell::UnsafeCell, sync::atomic::{AtomicU8, Ordering}};
use super::incoming::IncomingLink;
use super::pool::{self, Work, WorkFn, WORK_CAPACITY};

const PENDING: u8 = 1;
const RUNNING: u8 = 2;

/// A preallocated work item. Repeated submissions coalesce while pending;
/// submission during execution schedules one subsequent invocation.
pub struct StaticWork {
    func: WorkFn,
    arg: usize,
    state: AtomicU8,
    pub(super) incoming: IncomingLink,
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
        Self { func, arg, state: AtomicU8::new(0), incoming: IncomingLink::new(), next: UnsafeCell::new(None) }
    }

    /// Schedule from any context, including while holding a driver spinlock.
    /// # C: O(1) uncontended, retries on concurrent incoming publications
    pub fn schedule(&'static self) { self.schedule_on(pool::this_cpu()); }

    /// Coalesce or publish for process-context placement. # C: O(1) uncontended, retries on CAS contention
    pub(super) fn schedule_on(&'static self, cpu: usize) {
        if self.state.fetch_or(PENDING, Ordering::AcqRel) == 0 { super::incoming::push(self, cpu); }
    }

    /// Place this claimed node on an active worker pool. # C: O(CPUs) worst case
    pub(super) fn submit(&'static self, cpu: usize) {
        let work = Work { func: self.func, arg: self.arg, reserved: Some(self) };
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

#[derive(Clone, Copy)]
enum Link { Slot(usize), Reserved(&'static StaticWork) }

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
            Link::Reserved(node) => unsafe { &mut *node.next.get() },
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
            Link::Reserved(node) => Some(Work { func: node.func, arg: node.arg, reserved: Some(node) }),
            Link::Slot(index) => {
                self.free |= 1 << index;
                self.slots[index].work.take()
            }
        }
    }
}
