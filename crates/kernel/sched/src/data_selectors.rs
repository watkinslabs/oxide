//! Per-thread x86-64 user data selectors (DS, ES).
//!
//! The reference keeps `thread.ds`/`thread.es` per thread: the switch saves
//! the live pair into the outgoing thread and reloads the incoming pair
//! whenever either side is non-null, a fork child takes its parent's live
//! pair, and a new image starts with the pair its ABI defines — null for a
//! Linux image, the flat user data selector for a 64-bit Windows thread,
//! which runs with `DS = ES = SS`.

use core::sync::atomic::Ordering;

use crate::Task;

/// One packed pair: DS in the low half, ES in the high half.
pub type Pair = u32;

/// Pack `(ds, es)`. # C: O(1)
pub const fn pack(ds: u16, es: u16) -> Pair { ds as u32 | (es as u32) << 16 }
/// Unpack into `(ds, es)`. # C: O(1)
pub const fn unpack(pair: Pair) -> (u16, u16) { (pair as u16, (pair >> 16) as u16) }

/// The pair a new image starts with: null for a Linux image, the user data
/// selector for a Windows thread. # C: O(1)
pub const fn initial(nt: bool) -> Pair {
    if nt { pack(hal_x86_64::USER_DS, hal_x86_64::USER_DS) } else { pack(0, 0) }
}

/// Whether a switch from `prev` (the outgoing thread's live pair) to `next`
/// loads the registers: only when either side holds a non-null selector, so
/// a machine running only null-selector threads pays two reads per switch.
/// # C: O(1)
pub const fn switch_loads(prev: Pair, next: Pair) -> bool { prev | next != 0 }

/// Save the outgoing thread's live pair and load the incoming thread's.
/// # SAFETY: context switch at CPL 0, preemption off, `prev` the outgoing
/// and `next` the incoming task on this CPU.
/// # C: O(1)
pub unsafe fn switch_to(prev: &Task, next: &Task) {
    let (ds, es) = hal_x86_64::data_selectors::read();
    let live = pack(ds, es);
    prev.security.data_selectors.store(live, Ordering::Relaxed);
    let want = next.security.data_selectors.load(Ordering::Relaxed);
    if switch_loads(live, want) {
        let (ds, es) = unpack(want);
        // SAFETY: `want` is a pair this thread held when it last ran or the
        // pair its image was started with (`initial`).
        unsafe { hal_x86_64::data_selectors::load(ds, es); }
    }
}

/// Give `task` the pair a new image starts with; loaded at once when `task`
/// is the running thread, else at its next switch-in. # C: O(1)
pub fn start_image(task: &Task, nt: bool) {
    let pair = initial(nt);
    task.security.data_selectors.store(pair, Ordering::Relaxed);
    if crate::current().is_some_and(|current| core::ptr::eq(current, task)) {
        let (ds, es) = unpack(pair);
        // SAFETY: `initial` names only the null or the user data selector.
        unsafe { hal_x86_64::data_selectors::load(ds, es); }
    }
}

/// A fork child's pair: the creating thread's live registers. # C: O(1)
pub fn inherit(child: &Task) {
    let (ds, es) = hal_x86_64::data_selectors::read();
    child.security.data_selectors.store(pack(ds, es), Ordering::Relaxed);
}

#[cfg(test)]
#[path = "data_selectors/tests.rs"]
mod tests;
