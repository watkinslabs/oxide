//! Event-driven background reclaim. `kswapd` is woken by the allocator below
//! low watermark and reclaims through the canonical LRU/pageout transaction
//! until the current PMM zone reaches high watermark or no owner can release.


use sched::live::{WaitList, wait_event_worker};
use sync::{Reclaim, Spinlock};

use crate::shrinker::{shrink_node, SWAP_CLUSTER_MAX};
use crate::user_as::pageout::{reclaim_one_anon_page_in, ReclaimContext};
use crate::watermark::watermark_snapshot;

struct Request { pending: bool }

static REQUEST: Spinlock<Request, Reclaim> = Spinlock::new(Request { pending: false });
static WAIT: WaitList = WaitList::new();
const HIBERNATE_AGING_PASSES: usize = 3;
const DIRECT_RECLAIM_ANON_BATCH: usize = 4;

/// Run one direct reclaim pass inside the running task's reclaim context.
/// Answers whether it freed a page — the allocation slowpath reads it to
/// decide whether retrying is still worth anything, and only after it has
/// stopped answering `true` does the slowpath select an OOM victim. A task
/// already inside reclaim answers `false`: its own allocations must not
/// recurse, and the outer pass owns the progress. Another task's pass never
/// blocks this one. # C: O(shrinker scan + one LRU transaction)
pub(crate) fn direct_reclaim_once() -> bool {
    let Some(context) = ReclaimContext::enter() else { return false; };
    if crate::shrinker::shrinker_scan(SWAP_CLUSTER_MAX) != 0 { return true; }
    // A direct-reclaim pass is a cluster operation.  The old single-attempt
    // closure reclaimed at most one anonymous page per allocation miss, so a
    // page-lock or page-table collision discarded the whole opportunity and
    // forced the allocator straight back through the slow path.  Keep the
    // Linux-shaped bounded cluster, but let the LRU advance past refused
    // candidates; each pageout transaction still drops all guards before I/O.
    let mut progress = false;
    for _ in 0..DIRECT_RECLAIM_ANON_BATCH {
        if reclaim_one_anon_page_in(&context) { progress = true; }
    }
    progress
}

/// Reclaim up to `target` physical pages before hibernation snapshots buddy
/// truth. Anonymous pageout and registered shrinkers remain their canonical
/// owners; this function only drives them and measures the resulting buddy
/// free-page delta. # C: O(target * reclaim transaction)
/// # Ctx: blockable hibernation setup; users and freezable kernel threads frozen
pub fn reclaim_for_hibernate(target: usize) -> usize {
    if target == 0 { return 0; }
    let Some(pmm) = crate::setup::pmm_static() else { return 0; };
    let before = pmm.free_pages();
    let mut stalled = 0usize;
    loop {
        let freed = pmm.free_pages().saturating_sub(before) as usize;
        if freed >= target { return target; }
        if direct_reclaim_once() { stalled = 0; continue; }
        let remaining = target - freed;
        let aged = crate::setup::age_anon_for_hibernate(remaining);
        let _ = crate::shrinker::shrinker_scan(remaining);
        let now = pmm.free_pages().saturating_sub(before) as usize;
        if now > freed { stalled = 0; continue; }
        if aged.scanned == 0 && crate::shrinker::shrinker_count() == 0 { return freed; }
        stalled += 1;
        if stalled >= HIBERNATE_AGING_PASSES { return freed; }
    }
}

/// Pages current PMM reclaim owners report as theoretically reclaimable for
/// hibernation's best-effort image-size lower bound. # C: O(shrinkers)
pub fn hibernate_reclaimable_pages() -> usize {
    let state = crate::setup::reclaim_snapshot().unwrap_or_default();
    crate::shrinker::hibernate_reclaimable_pages(
        state, crate::shrinker::independent_shrinker_count())
}

/// Publish background work before waking the waiter. `REQUEST` serializes the
/// check-to-park handoff: a waker cannot pass this state update until the
/// kthread has enrolled on `WAIT`, so there is no deadline/poll fallback.
/// # C: O(1); # Lk: Reclaim then TaskList
pub(crate) fn wake_kswapd() {
    { REQUEST.lock().pending = true; }
    WAIT.wake_one();
}

fn take_request() -> bool {
    let mut request = REQUEST.lock();
    if request.pending {
        request.pending = false;
        return true;
    }
    false
}

fn reclaim_to_high() {
    loop {
        let Some(pmm) = crate::setup::pmm_static() else { return; };
        let snapshot = pmm.snapshot();
        let Some(watermark) = watermark_snapshot(snapshot.free_pages) else { return; };
        if watermark.free_pages >= watermark.zone.high { return; }
        let needed = watermark.zone.high.saturating_sub(watermark.free_pages) as usize;
        let Some(context) = ReclaimContext::enter() else { return; };
        if !shrink_node(needed, crate::shrinker::shrinker_scan, || reclaim_one_anon_page_in(&context)) { return; }
    }
}

extern "C" fn kswapd(_arg: usize) -> ! {
    loop {
        // SAFETY: event-worker context with no subsystem lock held; the shared
        // loop publishes before rechecking `REQUEST`, so a wake cannot be lost.
        let _ = unsafe { wait_event_worker(&WAIT, take_request) };
        reclaim_to_high();
    }
}

/// Spawn the kernel's single-zone kswapd after the runqueue exists. Future
/// NUMA zones instantiate one state/worker per zone; the current PMM has one
/// canonical normal zone, so one worker is the only truthful topology.
/// # C: O(1)
pub fn spawn_kswapd() -> Result<(), sched::live::SpawnError> {
    let tid = sched::live::next_tid();
    // SAFETY: kernel_main invokes this after scheduler runqueue installation;
    // the entry is static and needs no argument-owned memory.
    unsafe { sched::live::spawn_kernel_thread(tid, "kswapd0", kswapd, 0) }.map(|_| ())
}
