// Per-CPU softnet poll list and the NAPI half of one NET_RX pass.
//
// `incoming` is a lock-free LIFO the hard IRQ pushes onto; a pass splices it
// out whole and reverses it, so arrival order is FIFO. `carry` holds what a
// pass left behind: the instances it did not reach, then those that arrived
// during it, then those that used their full weight (requeued last). Each
// instance is on at most one list at a time — SCHED is the token — so the
// intrusive `next` link is never shared.

use core::sync::atomic::{AtomicPtr, Ordering};

use sync::Socket as PollListLockClass;

use super::limits::NAPI_POLL_WEIGHT;
use super::napi::{napi_complete, Napi};

/// FIFO of instances linked through `Napi::next`.
pub(super) struct Fifo { head: Option<&'static Napi>, tail: Option<&'static Napi> }

impl Fifo {
    const fn new() -> Self { Self { head: None, tail: None } }

    fn is_empty(&self) -> bool { self.head.is_none() }

    fn push_back(&mut self, n: &'static Napi) {
        n.next.store(core::ptr::null_mut(), Ordering::Release);
        match self.tail {
            Some(t) => t.next.store(n as *const Napi as *mut Napi, Ordering::Release),
            None => self.head = Some(n),
        }
        self.tail = Some(n);
    }

    fn pop_front(&mut self) -> Option<&'static Napi> {
        let n = self.head?;
        let next = n.next.swap(core::ptr::null_mut(), Ordering::AcqRel);
        // SAFETY: every `next` link is stored from a `&'static Napi` by push_back or PollList::schedule.
        self.head = if next.is_null() { None } else { Some(unsafe { &*next }) };
        if self.head.is_none() { self.tail = None; }
        Some(n)
    }

    fn append(&mut self, other: &mut Fifo) {
        while let Some(n) = other.pop_front() { self.push_back(n); }
    }
}

/// Outcome of one NAPI pass.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NapiPass {
    /// Packets the polled instances reported.
    pub work: usize,
    /// Instances remain queued: NET_RX must run again.
    pub more: bool,
    /// The budget or the time limit ended the pass (`time_squeeze`).
    pub squeezed: bool,
}

/// One CPU's `softnet_data.poll_list`.
pub struct PollList {
    incoming: AtomicPtr<Napi>,
    carry: crate::fib_lock::FibLock<Fifo, PollListLockClass>,
}

// SAFETY: Fifo holds only `&'static Napi`, whose fields are atomics; the carry lock serializes its links.
unsafe impl Send for Fifo {}

static LISTS: [PollList; cpu::MAX_CPUS] = [const { PollList::new() }; cpu::MAX_CPUS];

impl PollList {
    /// # C: O(1)
    pub const fn new() -> Self {
        Self { incoming: AtomicPtr::new(core::ptr::null_mut()), carry: crate::fib_lock::FibLock::new(Fifo::new()) }
    }

    /// This CPU's list. # C: O(1)
    pub fn this_cpu() -> &'static PollList { &LISTS[softirq::this_cpu() % cpu::MAX_CPUS] }

    /// Queue an instance whose SCHED bit the caller just won. Lock-free, so a
    /// hard IRQ may call it on top of a running pass. # Ctx: any # C: O(1)
    pub fn schedule(&'static self, n: &'static Napi) {
        n.set_owner(self);
        let raw = n as *const Napi as *mut Napi;
        let mut head = self.incoming.load(Ordering::Acquire);
        loop {
            n.next.store(head, Ordering::Release);
            match self.incoming.compare_exchange_weak(head, raw, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return,
                Err(h) => head = h,
            }
        }
    }

    /// Splice every instance queued since the last splice, in arrival order.
    /// # C: O(N spliced)
    fn splice_incoming(&self) -> Fifo {
        let mut raw = self.incoming.swap(core::ptr::null_mut(), Ordering::AcqRel);
        let mut out = Fifo::new();
        // The chain is newest-first; prepending each entry leaves oldest-first.
        while !raw.is_null() {
            // SAFETY: incoming links are stored from `&'static Napi` by schedule; the swap gave this pass sole ownership of the chain.
            let n: &'static Napi = unsafe { &*raw };
            raw = n.next.load(Ordering::Acquire);
            out.push_front(n);
        }
        out
    }

    /// True when nothing is queued. # C: O(1)
    pub fn is_empty(&self) -> bool {
        self.incoming.load(Ordering::Acquire).is_null() && self.carry.lock().is_empty()
    }

    /// NAPI half of `net_rx_action`: poll queued instances in order, each at
    /// most once, until the list drains, `budget` is spent, or `expired()`.
    /// # Ctx: NET_RX bottom half # C: O(budget + N queued)
    pub fn run(&'static self, budget: usize, expired: impl Fn() -> bool) -> NapiPass {
        let mut list = core::mem::replace(&mut *self.carry.lock(), Fifo::new());
        list.append(&mut self.splice_incoming());
        let mut repoll = Fifo::new();
        let mut left = budget as isize;
        let mut pass = NapiPass::default();
        loop {
            let Some(n) = list.pop_front() else {
                if !repoll.is_empty() { break; }
                let mut more = self.splice_incoming();
                if more.is_empty() { break; }
                list.append(&mut more);
                continue;
            };
            let work = napi_poll(n, &mut repoll);
            pass.work += work;
            left -= work as isize;
            if left <= 0 || expired() { pass.squeezed = true; break; }
        }
        list.append(&mut self.splice_incoming());
        list.append(&mut repoll);
        let mut carry = self.carry.lock();
        carry.append(&mut list);
        pass.more = !carry.is_empty();
        pass
    }
}

impl Fifo {
    fn push_front(&mut self, n: &'static Napi) {
        n.next.store(self.head.map_or(core::ptr::null_mut(), |h| h as *const Napi as *mut Napi), Ordering::Release);
        if self.tail.is_none() { self.tail = Some(n); }
        self.head = Some(n);
    }
}

/// Poll one instance with its weight. Below weight the driver completed it;
/// at full weight NET_RX still owns it and requeues it last, unless a disable
/// is waiting, which takes it instead. # C: O(driver poll)
fn napi_poll(n: &'static Napi, repoll: &mut Fifo) -> usize {
    let weight = NAPI_POLL_WEIGHT;
    let work = if n.is_scheduled() { n.call_poll(weight) } else { 0 };
    if work < weight { return work; }
    if n.disable_pending() { napi_complete(n); return work; }
    repoll.push_back(n);
    work
}
