// Per-cgroup memory counters: the single owner of memcg usage, limits, stat
// classes and events. Shaped as a hierarchical page counter: a charge adds to
// every ancestor's usage with one atomic each and backs out on the first
// level over its limit, so no hierarchy lock is ever taken on the charge or
// uncharge path. Limits are published here by control-file writes; readers
// of `memory.*` files read these atomics.

use alloc::sync::Arc;
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU64, Ordering};

use crate::tree::{MemoryCharge, MemoryEvent, MemoryEvents, MemoryKind, MemoryStats};

/// Configured-limit value meaning "max" (no limit).
pub const UNLIMITED: u64 = u64::MAX;
const KINDS: usize = 10;
const EVENTS: usize = 5;

/// One cgroup's memory controller state. Charges walk `parent` links, never
/// the hierarchy map.
pub struct MemCg {
    cgid: u64,
    parent: Option<Arc<MemCg>>,
    /// Hierarchical resident bytes: this cgroup plus every descendant.
    usage: AtomicU64,
    max: AtomicU64,
    high: AtomicU64,
    /// Hierarchical swap-slot bytes.
    swap_usage: AtomicU64,
    swap_max: AtomicU64,
    /// Memory controller enabled here; limits are inert while clear.
    enforced: AtomicBool,
    /// Directory removed: new charges are refused, see `try_charge`.
    offline: AtomicBool,
    /// Local resident bytes per owner class (`memory.stat`).
    local: [AtomicU64; KINDS],
    /// Local cumulative events (`memory.events.local`).
    events: [AtomicU64; EVENTS],
    /// Lookup-index chain link; written only by the index writer.
    pub(super) next: AtomicPtr<MemCg>,
}

fn kind_slot(kind: MemoryKind) -> usize {
    match kind {
        MemoryKind::Anon => 0, MemoryKind::File => 1, MemoryKind::Shmem => 2,
        MemoryKind::KernelStack => 3, MemoryKind::SlabReclaimable => 4,
        MemoryKind::SlabUnreclaimable => 5, MemoryKind::PageTables => 6,
        MemoryKind::PerCpu => 7, MemoryKind::Sock => 8, MemoryKind::Vmalloc => 9,
    }
}

fn event_slot(event: MemoryEvent) -> usize {
    match event {
        MemoryEvent::Low => 0, MemoryEvent::High => 1, MemoryEvent::Max => 2,
        MemoryEvent::Oom => 3, MemoryEvent::OomKill => 4,
    }
}

/// Saturating atomic subtract: a duplicate release clamps at zero, as the
/// page counter clamps an underflow. # C: O(1) amortized
fn sub_clamped(v: &AtomicU64, bytes: u64) {
    let _ = v.fetch_update(Ordering::AcqRel, Ordering::Acquire, |cur| Some(cur.saturating_sub(bytes)));
}

fn limit(v: Option<u64>) -> u64 { v.unwrap_or(UNLIMITED) }
fn configured(v: u64) -> Option<u64> { (v != UNLIMITED).then_some(v) }

impl MemCg {
    /// Counter for cgroup `cgid` under `parent`. # C: O(1)
    pub fn new(cgid: u64, parent: Option<Arc<MemCg>>, enforced: bool) -> Self {
        const ZERO: AtomicU64 = AtomicU64::new(0);
        Self {
            cgid, parent, usage: ZERO, max: AtomicU64::new(UNLIMITED), high: AtomicU64::new(UNLIMITED),
            swap_usage: ZERO, swap_max: AtomicU64::new(UNLIMITED),
            enforced: AtomicBool::new(enforced), offline: AtomicBool::new(false),
            local: [ZERO; KINDS], events: [ZERO; EVENTS], next: AtomicPtr::new(ptr::null_mut()),
        }
    }

    /// # C: O(1)
    pub fn cgid(&self) -> u64 { self.cgid }

    /// Charge `bytes` of class `kind` against every ancestor limit. On a
    /// limit failure nothing stays charged and the limiting cgroup records a
    /// `max` event. A below-to-above `memory.high` crossing records `high` at
    /// the crossing cgroup. # C: O(depth)
    /// # Ctx: any; lock-free
    pub fn try_charge(&self, kind: MemoryKind, bytes: u64) -> MemoryCharge {
        if bytes == 0 { return MemoryCharge::Charged { crossed_high: false }; }
        // Depth bitmask of below-to-above `memory.high` crossings; their
        // events are recorded only once the whole charge has committed.
        let mut crossed = 0u64;
        let mut depth = 0u32;
        let mut cur = Some(self);
        while let Some(m) = cur {
            // SeqCst pairs with `set_offline`: either the remover sees this
            // usage or this charger sees the offline flag.
            let new = m.usage.fetch_add(bytes, Ordering::SeqCst).wrapping_add(bytes);
            if m.enforced.load(Ordering::Acquire) {
                if new > m.max.load(Ordering::Acquire) {
                    sub_clamped(&m.usage, bytes);
                    self.cancel_below(m, bytes);
                    m.record(MemoryEvent::Max);
                    return MemoryCharge::Max { limit_cgid: m.cgid };
                }
                let high = m.high.load(Ordering::Acquire);
                if new - bytes <= high && new > high { crossed |= 1u64.checked_shl(depth).unwrap_or(0); }
            }
            cur = m.parent.as_deref();
            depth += 1;
        }
        if self.offline.load(Ordering::SeqCst) {
            self.cancel_below_all(bytes);
            return MemoryCharge::Offline;
        }
        self.local[kind_slot(kind)].fetch_add(bytes, Ordering::AcqRel);
        let (mut cur, mut bits) = (Some(self), crossed);
        while let (Some(m), true) = (cur, bits != 0) {
            if bits & 1 != 0 { m.record(MemoryEvent::High); }
            bits >>= 1;
            cur = m.parent.as_deref();
        }
        MemoryCharge::Charged { crossed_high: crossed != 0 }
    }

    /// Charge ignoring limits: an allocation that cannot fail or reclaim
    /// (atomic context) overcharges and lets later reclaim recover.
    /// # C: O(depth) # Ctx: any; lock-free
    pub fn force_charge(&self, kind: MemoryKind, bytes: u64) {
        let mut cur = Some(self);
        while let Some(m) = cur { m.usage.fetch_add(bytes, Ordering::SeqCst); cur = m.parent.as_deref(); }
        self.local[kind_slot(kind)].fetch_add(bytes, Ordering::AcqRel);
    }

    /// Release a charge made against this cgroup. # C: O(depth) # Ctx: any
    pub fn uncharge(&self, kind: MemoryKind, bytes: u64) {
        if bytes == 0 { return; }
        sub_clamped(&self.local[kind_slot(kind)], bytes);
        self.cancel_below_all(bytes);
    }

    /// Undo `bytes` on every level from `self` up to, not including, `stop`.
    fn cancel_below(&self, stop: &MemCg, bytes: u64) {
        let mut cur = Some(self);
        while let Some(m) = cur {
            if ptr::eq(m, stop) { return; }
            sub_clamped(&m.usage, bytes);
            cur = m.parent.as_deref();
        }
    }

    fn cancel_below_all(&self, bytes: u64) {
        let mut cur = Some(self);
        while let Some(m) = cur { sub_clamped(&m.usage, bytes); cur = m.parent.as_deref(); }
    }

    /// Reserve swap-slot bytes against every enforced `memory.swap.max`.
    /// # C: O(depth) # Ctx: any; lock-free
    pub fn try_charge_swap(&self, bytes: u64) -> bool {
        if bytes == 0 { return true; }
        let mut cur = Some(self);
        while let Some(m) = cur {
            let new = m.swap_usage.fetch_add(bytes, Ordering::SeqCst).wrapping_add(bytes);
            if m.enforced.load(Ordering::Acquire) && new > m.swap_max.load(Ordering::Acquire) {
                let mut undo = Some(self);
                while let Some(u) = undo {
                    sub_clamped(&u.swap_usage, bytes);
                    if ptr::eq(u, m) { break; }
                    undo = u.parent.as_deref();
                }
                return false;
            }
            cur = m.parent.as_deref();
        }
        if self.offline.load(Ordering::SeqCst) { self.uncharge_swap(bytes); return false; }
        true
    }

    /// Release a swap-slot charge. # C: O(depth) # Ctx: any
    pub fn uncharge_swap(&self, bytes: u64) {
        let mut cur = Some(self);
        while let Some(m) = cur { sub_clamped(&m.swap_usage, bytes); cur = m.parent.as_deref(); }
    }

    /// Count one lifecycle event here. # C: O(1) # Ctx: any
    pub fn record(&self, event: MemoryEvent) { self.events[event_slot(event)].fetch_add(1, Ordering::AcqRel); }

    /// `memory.current`: hierarchical resident bytes. # C: O(1)
    pub fn usage(&self) -> u64 { self.usage.load(Ordering::Acquire) }
    /// `memory.swap.current`. # C: O(1)
    pub fn swap_usage(&self) -> u64 { self.swap_usage.load(Ordering::Acquire) }
    /// Configured `memory.max`. # C: O(1)
    pub fn max(&self) -> Option<u64> { configured(self.max.load(Ordering::Acquire)) }
    /// Configured `memory.high`. # C: O(1)
    pub fn high(&self) -> Option<u64> { configured(self.high.load(Ordering::Acquire)) }
    /// Configured `memory.swap.max`. # C: O(1)
    pub fn swap_max(&self) -> Option<u64> { configured(self.swap_max.load(Ordering::Acquire)) }
    /// # C: O(1)
    pub fn set_max(&self, v: Option<u64>) { self.max.store(limit(v), Ordering::Release); }
    /// # C: O(1)
    pub fn set_high(&self, v: Option<u64>) { self.high.store(limit(v), Ordering::Release); }
    /// # C: O(1)
    pub fn set_swap_max(&self, v: Option<u64>) { self.swap_max.store(limit(v), Ordering::Release); }
    /// Memory controller enabled/disabled here by the parent's subtree_control. # C: O(1)
    pub fn set_enforced(&self, on: bool) { self.enforced.store(on, Ordering::Release); }

    /// Take the cgroup offline for directory removal. Fails, leaving it
    /// online, while any resident or swap charge remains. # C: O(1)
    pub fn set_offline(&self) -> bool {
        self.offline.store(true, Ordering::SeqCst);
        if self.usage.load(Ordering::SeqCst) != 0 || self.swap_usage.load(Ordering::SeqCst) != 0 {
            self.offline.store(false, Ordering::SeqCst);
            return false;
        }
        true
    }

    /// Local per-class resident bytes. # C: O(1)
    pub fn local_stats(&self) -> MemoryStats {
        let g = |i: usize| self.local[i].load(Ordering::Acquire);
        MemoryStats {
            anon: g(0), file: g(1), shmem: g(2), kernel_stack: g(3), slab_reclaimable: g(4),
            slab_unreclaimable: g(5), pagetables: g(6), percpu: g(7), sock: g(8), vmalloc: g(9),
        }
    }

    /// Local event counts. # C: O(1)
    pub fn local_events(&self) -> MemoryEvents {
        let g = |i: usize| self.events[i].load(Ordering::Acquire);
        MemoryEvents { low: g(0), high: g(1), max: g(2), oom: g(3), oom_kill: g(4) }
    }
}
