// cgid -> memcg lookup readable without the hierarchy lock: fixed hash
// buckets of RCU-protected chains. The owning `Tree` is the only writer
// (publication at node creation, unlink at removal, under its lock);
// readers walk under `rcu_read_lock`, and an unlinked counter is freed only
// after a grace period, as cgroup id lookup is RCU-protected in Linux.

use alloc::boxed::Box;
use alloc::sync::Arc;
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicPtr, Ordering};

use super::counter::MemCg;

const BUCKETS: usize = 256;

/// Lock-free reader index over the published memcgs of one hierarchy.
pub struct MemcgIndex {
    buckets: [AtomicPtr<MemCg>; BUCKETS],
    /// Hierarchy mounted: before this, every charge is admitted unaccounted.
    mounted: AtomicBool,
}

/// An unlinked chain entry awaiting its grace period.
struct Retired(*const MemCg);
// SAFETY: Retired carries the index's own strong Arc<MemCg> reference to the
// RCU callback; MemCg is Send + Sync, so dropping it on another CPU is sound.
unsafe impl Send for Retired {}

fn bucket(cgid: u64) -> usize { (cgid as usize) % BUCKETS }

impl Default for MemcgIndex {
    fn default() -> Self { Self::new() }
}

impl MemcgIndex {
    /// # C: O(1)
    pub const fn new() -> Self {
        const EMPTY: AtomicPtr<MemCg> = AtomicPtr::new(ptr::null_mut());
        Self { buckets: [EMPTY; BUCKETS], mounted: AtomicBool::new(false) }
    }

    /// True once the hierarchy root has been published. # C: O(1)
    pub fn is_mounted(&self) -> bool { self.mounted.load(Ordering::Acquire) }

    /// Publish `m`. Writer side: the owning tree serializes every call.
    /// # C: O(1) # Lk: owning tree lock held
    pub(crate) fn publish(&self, m: &Arc<MemCg>) {
        let head = &self.buckets[bucket(m.cgid())];
        m.next.store(head.load(Ordering::Acquire), Ordering::Relaxed);
        head.store(Arc::into_raw(Arc::clone(m)) as *mut MemCg, Ordering::Release);
        if m.cgid() == crate::tree::ROOT { self.mounted.store(true, Ordering::Release); }
    }

    /// Unlink `cgid` and drop the index's reference after a grace period.
    /// # C: O(chain) # Lk: owning tree lock held
    pub(crate) fn unpublish(&self, cgid: u64) {
        let mut link = &self.buckets[bucket(cgid)];
        loop {
            let cur = link.load(Ordering::Acquire);
            if cur.is_null() { return; }
            // SAFETY: chain entries are published Arc<MemCg> pointers and only
            // this writer (serialized by the tree lock) unlinks them.
            let m = unsafe { &*cur };
            if m.cgid() == cgid {
                link.store(m.next.load(Ordering::Acquire), Ordering::Release);
                let retired = Retired(cur);
                sync::call_rcu(Box::new(move || {
                    let r = retired;
                    // SAFETY: Retired holds the reference from publish's
                    // Arc::into_raw; the grace period has drained every reader.
                    drop(unsafe { Arc::from_raw(r.0) });
                }));
                return;
            }
            link = &m.next;
        }
    }

    /// Run `f` on the published memcg for `cgid`. # C: O(chain)
    /// # Ctx: any, including IRQ; takes no lock
    pub fn with<R>(&self, cgid: u64, f: impl FnOnce(&MemCg) -> R) -> Option<R> {
        let _rcu = sync::rcu_read_lock();
        let mut cur = self.buckets[bucket(cgid)].load(Ordering::Acquire);
        while !cur.is_null() {
            // SAFETY: a published entry is freed only after a grace period that
            // this RCU read section holds open.
            let m = unsafe { &*cur };
            if m.cgid() == cgid { return Some(f(m)); }
            cur = m.next.load(Ordering::Acquire);
        }
        None
    }
}
