// virtio-blk request buffers are `block::RequestPool` storage: completion
// retires a buffer to its queue and never returns it to the page allocator
// (KI-2269: that release held the BlockIo softirq on the global PMM lock).

use crate::modern::pool_cap;

/// One descriptor head per three-descriptor chain bounds the requests a queue
/// can have posted, and so the buffers worth keeping.
#[test]
fn pool_capacity_is_the_queue_head_count() {
    assert_eq!(pool_cap(256), 85);
    assert_eq!(pool_cap(128), 42);
    assert_eq!(pool_cap(2), 0);
}

/// The completion walker retires through the queue pool and never calls the
/// page allocator itself.
#[test]
fn completion_walker_retires_to_the_pool_not_the_page_allocator() {
    let source = include_str!("../modern/drain.rs");
    let walker = source.split("pub(super) fn drain_owned_completions").nth(1)
        .and_then(|rest| rest.split("#[cfg(test)]").next())
        .expect("completion walker body");
    assert!(walker.contains("self.retire_bounce(q,"), "completion retires to its queue");
    assert!(!walker.contains("free_contig"), "completion must not release to the PMM");
    assert!(!walker.contains("unmap_dma"), "completion must not tear down the mapping");
}

/// Teardown releases the retained buffers with the cancelled requests.
#[test]
fn cancellation_releases_the_queue_pool() {
    let source = include_str!("../modern/teardown.rs");
    let cancel = source.split("pub(super) fn cancel_owned_requests").nth(1).expect("cancel body");
    assert!(cancel.contains("self.release_pool(q)"), "every queue's pool is released on cancel");
}
