//! Fence context numbering. Context 0 belongs to stub fences; allocation
//! starts at 1 and never reuses a number.

use core::sync::atomic::{AtomicU64, Ordering};

static NEXT_CONTEXT: AtomicU64 = AtomicU64::new(1);

/// Reserve `num` consecutive fence contexts; returns the first. `num == 0`
/// returns the next unreserved number without reserving it. # C: O(1)
pub fn context_alloc(num: u64) -> u64 { NEXT_CONTEXT.fetch_add(num, Ordering::AcqRel) }

/// Seqno `f1` is chronologically after `f2` on one context. 32-bit
/// timelines compare by wrapping difference; 64-bit timelines compare
/// directly. # C: O(1)
pub fn seqno_is_later(seqno64: bool, f1: u64, f2: u64) -> bool {
    if seqno64 { return f1 > f2; }
    (f1 as u32).wrapping_sub(f2 as u32) as i32 > 0
}
