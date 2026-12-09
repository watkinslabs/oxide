// NAPI instance: the single owner of "may this device's receive path run".
//
// One `Napi` per device RX context, embedded in driver state with `'static`
// lifetime (the per-CPU poll list links instances by address). The hard IRQ
// claims the instance with `napi_schedule`, masking its own device causes;
// NET_RX polls only claimed instances; the driver's poll hands ownership back
// with `napi_complete_done` and unmasks only when that returns true. An
// instance its IRQ never scheduled is never polled.
//
// State word (`SCHED`, `MISSED`, `DISABLE`, `LISTED`):
// - SCHED: owned by NET_RX (on a poll list or in poll), or disabled.
// - MISSED: an IRQ arrived while SCHED; completion keeps SCHED and requeues.
// - DISABLE: `napi_disable` pending; schedule refuses, a full-weight poll
//   completes instead of requeueing.
// - LISTED: between `netif_napi_add` and `netif_napi_del`.

use core::sync::atomic::{AtomicPtr, AtomicU32, AtomicUsize, Ordering};

use super::poll_list::PollList;

pub const NAPI_STATE_SCHED: u32 = 1 << 0;
pub const NAPI_STATE_MISSED: u32 = 1 << 1;
pub const NAPI_STATE_DISABLE: u32 = 1 << 2;
pub const NAPI_STATE_LISTED: u32 = 1 << 3;

/// Driver poll: `(instance, budget) -> work done`. Work below `budget` means
/// the driver drained and must have called [`napi_complete_done`]; work equal
/// to `budget` leaves the instance owned by NET_RX, which requeues it.
pub type PollFn = fn(&'static Napi, usize) -> usize;

/// One schedulable receive context. # Lk: state word is lock-free; `next` is
/// owned by whichever poll list currently holds the instance.
pub struct Napi {
    state: AtomicU32,
    poll: AtomicPtr<()>,
    ctx: AtomicUsize,
    pub(super) next: AtomicPtr<Napi>,
    owner: AtomicPtr<PollList>,
}

impl Napi {
    /// Unlisted, unschedulable instance. # C: O(1)
    pub const fn new() -> Self {
        Self {
            state: AtomicU32::new(NAPI_STATE_SCHED),
            poll: AtomicPtr::new(core::ptr::null_mut()),
            ctx: AtomicUsize::new(0),
            next: AtomicPtr::new(core::ptr::null_mut()),
            owner: AtomicPtr::new(core::ptr::null_mut()),
        }
    }

    /// Driver context given to [`netif_napi_add`]. # C: O(1)
    pub fn ctx(&self) -> usize { self.ctx.load(Ordering::Acquire) }

    /// Raw state word. # C: O(1)
    pub fn state(&self) -> u32 { self.state.load(Ordering::Acquire) }

    /// Owned by NET_RX (scheduled, polling, or disabled). # C: O(1)
    pub fn is_scheduled(&self) -> bool { self.state() & NAPI_STATE_SCHED != 0 }

    /// `napi_disable` is waiting for this instance. # C: O(1)
    pub fn disable_pending(&self) -> bool { self.state() & NAPI_STATE_DISABLE != 0 }

    /// Run the driver poll. # C: O(driver poll)
    pub(super) fn call_poll(&'static self, budget: usize) -> usize {
        let raw = self.poll.load(Ordering::Acquire);
        if raw.is_null() { return 0; }
        // SAFETY: raw was stored by netif_napi_add from a live `PollFn` and is cleared only by netif_napi_del after napi_disable drained every poll; the reverse cast restores the identical ABI.
        let f: PollFn = unsafe { core::mem::transmute::<*mut (), PollFn>(raw) };
        f(self, budget)
    }

    /// Record the list this instance was queued on (`list_owner`). # C: O(1)
    pub(super) fn set_owner(&self, list: &'static PollList) {
        self.owner.store(list as *const PollList as *mut PollList, Ordering::Release);
    }

    fn owner(&self) -> Option<&'static PollList> {
        let raw = self.owner.load(Ordering::Acquire);
        // SAFETY: owner is only ever stored from a `&'static PollList` in set_owner.
        if raw.is_null() { None } else { Some(unsafe { &*raw }) }
    }
}

impl Default for Napi { fn default() -> Self { Self::new() } }

/// Attach `poll`/`ctx` to `n`. The instance stays disabled (SCHED held) until
/// [`napi_enable`]. # Ctx: process # C: O(1)
pub fn netif_napi_add(n: &'static Napi, poll: PollFn, ctx: usize) {
    super::action::install();
    n.ctx.store(ctx, Ordering::Release);
    n.poll.store(poll as *mut (), Ordering::Release);
    n.state.store(NAPI_STATE_SCHED | NAPI_STATE_LISTED, Ordering::Release);
}

/// Detach a disabled instance. No-op when not listed. # Ctx: process # C: O(1)
pub fn netif_napi_del(n: &'static Napi) {
    if n.state.fetch_and(!NAPI_STATE_LISTED, Ordering::AcqRel) & NAPI_STATE_LISTED == 0 { return; }
    n.poll.store(core::ptr::null_mut(), Ordering::Release);
}

/// Allow scheduling. Expects a disabled instance. # C: O(1)
pub fn napi_enable(n: &'static Napi) {
    n.state.fetch_and(!NAPI_STATE_SCHED, Ordering::AcqRel);
}

/// Refuse further scheduling and wait until any queued or running poll has
/// completed, then hold SCHED so the instance stays unschedulable. Must be
/// paired with a prior [`napi_enable`]: disabling a disabled instance waits
/// forever, as it does in the reference.
/// # Ctx: process, BH enabled (the owning CPU's NET_RX must be able to run)
/// # Sleeps: spins on the state word # C: O(outstanding poll)
pub fn napi_disable(n: &'static Napi) {
    n.state.fetch_or(NAPI_STATE_DISABLE, Ordering::AcqRel);
    let mut val = n.state.load(Ordering::Acquire);
    loop {
        while val & NAPI_STATE_SCHED != 0 {
            core::hint::spin_loop();
            val = n.state.load(Ordering::Acquire);
        }
        match n.state.compare_exchange_weak(val, val | NAPI_STATE_SCHED, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => break,
            Err(v) => val = v,
        }
    }
    n.state.fetch_and(!NAPI_STATE_DISABLE, Ordering::AcqRel);
}

/// Claim the instance for NET_RX. True = caller now owns the poll and must
/// queue it ([`__napi_schedule`]); false = already scheduled (MISSED is
/// recorded so completion polls once more) or disabling.
/// # Ctx: any, including hard IRQ # C: O(1)
pub fn napi_schedule_prep(n: &'static Napi) -> bool {
    let mut val = n.state.load(Ordering::Acquire);
    loop {
        if val & NAPI_STATE_DISABLE != 0 { return false; }
        let mut new = val | NAPI_STATE_SCHED;
        if val & NAPI_STATE_SCHED != 0 { new |= NAPI_STATE_MISSED; }
        match n.state.compare_exchange_weak(val, new, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return val & NAPI_STATE_SCHED == 0,
            Err(v) => val = v,
        }
    }
}

/// Queue a claimed instance on this CPU's poll list and raise NET_RX.
/// # Ctx: any, including hard IRQ # C: O(1)
pub fn __napi_schedule(n: &'static Napi) {
    PollList::this_cpu().schedule(n);
    super::bh::raise_net_rx();
}

/// `napi_schedule_prep` + `__napi_schedule`. # Ctx: any # C: O(1)
pub fn napi_schedule(n: &'static Napi) -> bool {
    if !napi_schedule_prep(n) { return false; }
    __napi_schedule(n);
    true
}

/// Return ownership after a poll that did less than its budget. True = the
/// instance is idle and the driver re-enables its interrupt; false = an IRQ
/// was MISSED during the poll and the instance was requeued, so the driver
/// keeps its interrupt masked.
/// # Ctx: the instance's poll # C: O(1)
pub fn napi_complete_done(n: &'static Napi, _work_done: usize) -> bool {
    let mut val = n.state.load(Ordering::Acquire);
    loop {
        let mut new = val & !(NAPI_STATE_MISSED | NAPI_STATE_SCHED);
        if val & NAPI_STATE_MISSED != 0 { new |= NAPI_STATE_SCHED; }
        match n.state.compare_exchange_weak(val, new, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => break,
            Err(v) => val = v,
        }
    }
    if val & NAPI_STATE_MISSED != 0 {
        match n.owner() {
            Some(list) => { list.schedule(n); super::bh::raise_net_rx(); }
            None => __napi_schedule(n),
        }
        return false;
    }
    true
}

/// [`napi_complete_done`] with no work accounted. # C: O(1)
pub fn napi_complete(n: &'static Napi) -> bool { napi_complete_done(n, 0) }

#[cfg(test)]
#[path = "tests/napi.rs"]
mod tests;
