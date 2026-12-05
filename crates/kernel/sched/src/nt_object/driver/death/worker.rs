//! The reclaim worker on a running scheduler: one preallocated work item,
//! coalesced while pending, run in process context.
use crate::live::workqueue::StaticWork;

static REAP: StaticWork = StaticWork::new(reap, 0);

fn reap(_: usize) { super::reap_dead_kernel_objects(); }

/// Schedule the reclaim from any context. # C: O(1)
pub(super) fn schedule() { REAP.schedule(); }
