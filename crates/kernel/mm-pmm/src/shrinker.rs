//! PMM shrinker registry. Callbacks are copied before invocation so reclaim
//! never holds registry serialization across a subsystem lock or PMM release.

use alloc::vec::Vec;

use sync::{Spinlock, TaskList};

/// One Linux-shaped shrinker callback pair. `count_objects` reports only
/// reclaimable objects; `scan_objects` releases at most its requested budget
/// where the owner can make that guarantee.
#[derive(Copy, Clone)]
pub struct Shrinker {
    pub class: ShrinkerClass,
    pub count_objects: fn() -> usize,
    pub scan_objects: fn(usize) -> usize,
}

/// Whether the shrinker's objects already occur in the canonical anon/file
/// LRU counts used by hibernation sizing.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum ShrinkerClass { Independent, LruBacked }

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum ShrinkerError { Duplicate, NoMem }

static SHRINKERS: Spinlock<Vec<Shrinker>, TaskList> = Spinlock::new(Vec::new());

/// Register one subsystem's canonical reclaim callbacks. Duplicate callbacks
/// are rejected so one cache cannot have two PMM reclaim owners. # C: O(N)
pub fn register_shrinker(shrinker: Shrinker) -> Result<(), ShrinkerError> {
    let mut shrinkers = SHRINKERS.lock();
    if shrinkers.iter().any(|registered| {
        registered.count_objects as usize == shrinker.count_objects as usize
            && registered.scan_objects as usize == shrinker.scan_objects as usize
    }) { return Err(ShrinkerError::Duplicate); }
    shrinkers.try_reserve(1).map_err(|_| ShrinkerError::NoMem)?;
    shrinkers.push(shrinker);
    Ok(())
}

/// Count reclaimable objects without holding the registry lock over a callback.
/// # C: O(number of shrinkers)
pub fn shrinker_count() -> usize {
    let callbacks = { SHRINKERS.lock().clone() };
    callbacks.into_iter().fold(0usize, |count, shrinker| count.saturating_add((shrinker.count_objects)()))
}

/// Count reclaimable objects not already represented by an LRU page count.
/// # C: O(number of shrinkers)
pub fn independent_shrinker_count() -> usize {
    let callbacks = { SHRINKERS.lock().clone() };
    callbacks.into_iter().filter(|shrinker| shrinker.class == ShrinkerClass::Independent)
        .fold(0usize, |count, shrinker| count.saturating_add((shrinker.count_objects)()))
}

/// Linux-shaped hibernation lower-bound population: every reclaim LRU plus
/// only shrinker pages not already represented there. # C: O(1)
pub(crate) fn hibernate_reclaimable_pages(state: crate::reclaim::ReclaimSnapshot,
                                           independent: usize) -> usize {
    let lru = state.inactive_anon.saturating_add(state.active_anon)
        .saturating_add(state.inactive_file).saturating_add(state.active_file) as usize;
    lru.saturating_add(independent)
}

/// Run registered cache reclaim outside registry serialization. Each callback
/// receives only the still-unmet budget, preventing one owner from consuming
/// an unbounded direct-reclaim scan. # C: O(number of shrinkers)
pub fn shrinker_scan(target: usize) -> usize {
    let callbacks = { SHRINKERS.lock().clone() };
    let mut released = 0usize;
    for shrinker in callbacks {
        let Some(remaining) = target.checked_sub(released) else { break; };
        if remaining == 0 { break; }
        released = released.saturating_add((shrinker.scan_objects)(remaining));
    }
    released
}

/// Pages one direct-reclaim pass asks the caches for (the reference's
/// `SWAP_CLUSTER_MAX`).
pub const SWAP_CLUSTER_MAX: usize = 32;

/// One reclaim pass over this node's owners: the registered caches — every
/// file page cache that keeps its own LRU, slab, and the rest — then, only
/// when they freed nothing, anonymous LRU pageout. Clean cache goes before
/// anonymous memory is swapped, as the reference's cache-trim mode reclaims
/// plentiful inactive file pages before it touches the anonymous set. kswapd
/// and direct reclaim run the same pass, so a clean cached page the background
/// path may drop is one the allocation slowpath drops before it asks for an
/// OOM victim. Answers whether either freed anything.
/// # C: O(shrinker scan + one LRU transaction)
pub fn shrink_node<S, A>(budget: usize, caches: S, anon: A) -> bool
where S: FnOnce(usize) -> usize, A: FnOnce() -> bool {
    if caches(budget) > 0 { return true; }
    anon()
}

#[cfg(test)]
#[path = "shrinker/node_tests.rs"]
mod node_tests;

#[cfg(test)]
mod tests {
    use core::sync::atomic::{AtomicUsize, Ordering};

    use super::{independent_shrinker_count, register_shrinker, shrinker_count,
        shrinker_scan, Shrinker, ShrinkerClass, ShrinkerError};

    static COUNT: AtomicUsize = AtomicUsize::new(0);
    static SCANNED: AtomicUsize = AtomicUsize::new(0);
    const RECLAIMABLE_OBJECTS: usize = 3;
    const REQUESTED_OBJECTS: usize = 2;

    fn count() -> usize { RECLAIMABLE_OBJECTS }
    fn scan(target: usize) -> usize { SCANNED.fetch_add(target, Ordering::SeqCst); target }

    #[test]
    fn callbacks_register_once_and_scan_only_the_requested_budget() {
        let shrinker = Shrinker { class: ShrinkerClass::Independent,
            count_objects: count, scan_objects: scan };
        let _ = register_shrinker(shrinker);
        assert_eq!(register_shrinker(shrinker), Err(ShrinkerError::Duplicate));
        assert!(shrinker_count() >= RECLAIMABLE_OBJECTS);
        assert!(independent_shrinker_count() >= RECLAIMABLE_OBJECTS);
        assert_eq!(shrinker_scan(REQUESTED_OBJECTS), REQUESTED_OBJECTS);
        assert!(SCANNED.load(Ordering::SeqCst) >= REQUESTED_OBJECTS);
        COUNT.fetch_add(0, Ordering::SeqCst);
    }


    #[test]
    fn hibernate_minimum_counts_lrus_and_only_independent_shrinkers() {
        let state = crate::reclaim::ReclaimSnapshot { inactive_anon: 2, active_anon: 3,
            inactive_file: 5, active_file: 7, ..Default::default() };
        assert_eq!(super::hibernate_reclaimable_pages(state, 11), 28);
    }
}
