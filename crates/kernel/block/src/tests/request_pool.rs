use super::RequestPool;
use alloc::vec::Vec;

/// A retired entry is handed to the next request on the queue.
#[test]
fn a_retired_entry_is_reused_by_the_next_request() {
    let mut pool = RequestPool::new();
    assert_eq!(pool.take(), None);
    assert_eq!(pool.put(1u64, 4), None, "below depth the queue keeps it");
    assert_eq!(pool.take(), Some(1));
    assert_eq!(pool.take(), None);
}

/// Past the queue depth the pool hands the entry back for release, so a burst
/// of submitters that deferred cannot grow a queue's memory without bound.
#[test]
fn a_full_pool_returns_the_entry_for_release() {
    let mut pool = RequestPool::new();
    for n in 0..3u64 { assert_eq!(pool.put(n, 3), None); }
    assert_eq!(pool.put(9, 3), Some(9));
    assert_eq!(pool.len(), 3);
    assert_eq!(pool.take_all().len(), 3, "teardown releases every retained entry");
    assert!(pool.is_empty());
}

/// Steady state, driven the way a queue drives it: `depth` requests in flight,
/// each completion retiring its storage and the next submission taking one.
/// The allocator is reached `depth` times while the pool warms and never
/// again, and completion never releases.
#[test]
fn steady_state_reaches_the_allocator_only_while_the_pool_warms() {
    const QUEUE_DEPTH: usize = 85;
    for depth in [1usize, 4, 16, QUEUE_DEPTH] {
        let mut pool = RequestPool::new();
        let (mut allocated, mut released) = (0u64, 0u64);
        let mut inflight: Vec<u64> = Vec::new();
        for round in 0..1000usize {
            while inflight.len() < depth {
                let entry = pool.take().unwrap_or_else(|| { allocated += 1; allocated });
                inflight.push(entry);
            }
            let done = inflight.remove(round % inflight.len());
            if pool.put(done, QUEUE_DEPTH).is_some() { released += 1; }
        }
        assert_eq!(allocated, depth as u64, "depth {depth}: one allocation per concurrent request");
        assert_eq!(released, 0, "depth {depth}: completion must not release");
    }
}
