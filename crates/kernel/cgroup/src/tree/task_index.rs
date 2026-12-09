// tid -> cgid membership readable without the hierarchy lock: the task's
// cgroup pointer. Fixed hash buckets of RCU-protected chains. The owning
// `Tree` is the only writer (under its lock, as the per-task cgroup pointer
// changes only under the hierarchy lock on fork, migration and exit);
// readers walk under `rcu_read_lock` from any context, including the
// scheduler's switch path with a runqueue lock held. An unlinked entry is
// freed only after a grace period.

use alloc::boxed::Box;
use core::ptr;
use core::sync::atomic::{AtomicPtr, AtomicU64, Ordering};

const BUCKETS: usize = 1024;

/// One task's membership: the only record of which cgroup `tid` is in.
struct Entry {
    tid: u64,
    cgid: AtomicU64,
    next: AtomicPtr<Entry>,
}

/// An unlinked entry awaiting its grace period.
struct Retired(*mut Entry);
// SAFETY: Retired carries the index's sole Box<Entry> ownership to the RCU
// callback; Entry holds only atomics and a u64, so freeing it on another CPU
// is sound.
unsafe impl Send for Retired {}

fn bucket(tid: u64) -> usize { (tid as usize) % BUCKETS }

/// Lock-free reader index over every tracked task's cgroup.
pub struct TaskIndex {
    buckets: [AtomicPtr<Entry>; BUCKETS],
}

impl Default for TaskIndex {
    fn default() -> Self { Self::new() }
}

impl TaskIndex {
    /// # C: O(1)
    pub const fn new() -> Self {
        const EMPTY: AtomicPtr<Entry> = AtomicPtr::new(ptr::null_mut());
        Self { buckets: [EMPTY; BUCKETS] }
    }

    /// Cgroup of `tid`, or `None` when untracked. # C: O(chain)
    /// # Ctx: any, including IRQ and runqueue-locked; takes no lock
    pub fn get(&self, tid: u64) -> Option<u64> {
        let _rcu = sync::rcu_read_lock();
        let mut cur = self.buckets[bucket(tid)].load(Ordering::Acquire);
        while !cur.is_null() {
            // SAFETY: a published entry is freed only after a grace period
            // that this RCU read section holds open.
            let e = unsafe { &*cur };
            if e.tid == tid { return Some(e.cgid.load(Ordering::Acquire)); }
            cur = e.next.load(Ordering::Acquire);
        }
        None
    }

    /// Place `tid` in `cgid`, publishing a new entry when untracked.
    /// # C: O(chain) # Lk: owning tree lock held
    pub(crate) fn set(&self, tid: u64, cgid: u64) {
        let head = &self.buckets[bucket(tid)];
        let mut cur = head.load(Ordering::Acquire);
        while !cur.is_null() {
            // SAFETY: only this writer (serialized by the tree lock) unlinks
            // and frees entries, so a reachable entry is live here.
            let e = unsafe { &*cur };
            if e.tid == tid { e.cgid.store(cgid, Ordering::Release); return; }
            cur = e.next.load(Ordering::Acquire);
        }
        let e = Box::new(Entry { tid, cgid: AtomicU64::new(cgid), next: AtomicPtr::new(head.load(Ordering::Acquire)) });
        head.store(Box::into_raw(e), Ordering::Release);
    }

    /// Unlink `tid` and free its entry after a grace period.
    /// # C: O(chain) # Lk: owning tree lock held
    pub(crate) fn remove(&self, tid: u64) {
        let mut link = &self.buckets[bucket(tid)];
        loop {
            let cur = link.load(Ordering::Acquire);
            if cur.is_null() { return; }
            // SAFETY: as in `set`: the serialized writer sees live entries.
            let e = unsafe { &*cur };
            if e.tid == tid {
                link.store(e.next.load(Ordering::Acquire), Ordering::Release);
                let retired = Retired(cur);
                sync::call_rcu(Box::new(move || {
                    let r = retired;
                    // SAFETY: Retired holds the Box::into_raw ownership from
                    // `set`; the grace period has drained every reader.
                    drop(unsafe { Box::from_raw(r.0) });
                }));
                return;
            }
            link = &e.next;
        }
    }
}
