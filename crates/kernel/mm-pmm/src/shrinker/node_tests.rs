//! Reclaim pass ordering: clean cache pages are given up before the
//! allocation slowpath selects an OOM victim.

use core::cell::Cell;

use super::{shrink_node, SWAP_CLUSTER_MAX};
use crate::oom_entry::{run_slowpath, OomOutcome};

/// A machine with no swap and `cached` clean page-cache pages: anonymous
/// pageout can never progress, so only the caches stand between the
/// allocation and the killer. Returns `(allocated, kills, cache left)`.
fn swapless_alloc(cached: usize) -> (bool, u32, usize) {
    let free = Cell::new(0usize);
    let cache = Cell::new(cached);
    let kills = Cell::new(0u32);
    let out = run_slowpath(0, true,
        || if free.get() > 0 { free.set(free.get() - 1); Some(()) } else { None },
        || shrink_node(SWAP_CLUSTER_MAX, || false, |budget| {
            let n = budget.min(cache.get());
            cache.set(cache.get() - n);
            free.set(free.get() + n);
            n
        }),
        || { kills.set(kills.get() + 1); OomOutcome::NoKillable });
    (out.is_some(), kills.get(), cache.get())
}

#[test]
fn clean_cache_is_reclaimed_before_any_victim_is_selected() {
    let (allocated, kills, left) = swapless_alloc(4);
    assert!(allocated, "reclaiming the clean cache satisfies the allocation");
    assert_eq!(kills, 0, "no victim while a clean cached page could still go");
    assert_eq!(left, 0, "the cache gave its pages to the allocation");
}

#[test]
fn an_empty_cache_on_a_swapless_machine_reaches_the_killer() {
    let (allocated, kills, _) = swapless_alloc(0);
    assert!(!allocated);
    assert_eq!(kills, 1, "with nothing reclaimable the slowpath asks for a victim");
}

#[test]
fn anonymous_progress_spares_the_caches() {
    let asked = Cell::new(0usize);
    assert!(shrink_node(SWAP_CLUSTER_MAX, || true, |n| { asked.set(n); n }));
    assert_eq!(asked.get(), 0, "a pass that paged out an anonymous page is done");
    assert!(shrink_node(SWAP_CLUSTER_MAX, || false, |n| { asked.set(n); 1 }));
    assert_eq!(asked.get(), SWAP_CLUSTER_MAX, "the caches are asked for one cluster");
    assert!(!shrink_node(SWAP_CLUSTER_MAX, || false, |_| 0), "no owner freed anything");
}
