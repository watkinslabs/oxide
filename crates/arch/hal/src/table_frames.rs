//! Intermediate page-table frames are charged and allocated by PMM before
//! entering a PTE critical section. The architecture walker consumes a spare
//! only when it publishes a previously missing table.

use core::sync::atomic::{AtomicPtr, Ordering};
use crate::pt_walker::WalkErr;

pub struct FrameOps {
    pub alloc: fn(u64) -> Option<u64>,
    pub free: unsafe fn(u64),
}

static FRAMES: AtomicPtr<FrameOps> = AtomicPtr::new(core::ptr::null_mut());

/// Publish the canonical PMM owner for both architectures. # C: O(1)
pub fn install_frames(ops: &'static FrameOps) {
    let ptr = core::ptr::from_ref(ops).cast_mut();
    if let Err(prev) = FRAMES.compare_exchange(core::ptr::null_mut(), ptr, Ordering::Release, Ordering::Relaxed) {
        assert_eq!(prev, ptr, "conflicting page-table frame owner");
    }
}

fn frames() -> Option<&'static FrameOps> {
    // SAFETY: install_frames publishes an immutable static object.
    unsafe { FRAMES.load(Ordering::Acquire).as_ref() }
}

/// Allocate one table charged against its explicit root. # C: O(PMM allocation)
pub fn alloc_frame(root: u64) -> Option<u64> { (frames()?.alloc)(root) }

/// Run an empty-leaf installation attempt with a spare for missing table levels.
/// The attempt acquires and releases the PTE locks and rechecks its mapping on
/// each invocation. An uncontended populated table needs no allocation.
/// # C: O(walk depth × allocation cost)
pub fn with_spare<T>(
    root: u64, attempt: impl FnMut(&mut Option<u64>) -> Result<T, WalkErr>,
) -> Result<T, WalkErr> {
    with_allocator(attempt, || alloc_frame(root), |pa| {
        // SAFETY: the unconsumed spare was allocated by this immutable frame owner.
        unsafe { (frames().expect("allocated page-table spare has an owner").free)(pa); }
    })
}

/// [`with_spare`] over explicit allocate/free hooks. # C: O(walk depth × allocation cost)
pub(crate) fn with_allocator<T>(
    mut attempt: impl FnMut(&mut Option<u64>) -> Result<T, WalkErr>,
    mut alloc: impl FnMut() -> Option<u64>, mut free: impl FnMut(u64),
) -> Result<T, WalkErr> {
    let mut spare = None;
    loop {
        let result = attempt(&mut spare);
        if !matches!(result, Err(WalkErr::AllocFailed)) || spare.is_some() {
            if let Some(pa) = spare { free(pa); }
            return result;
        }
        spare = Some(alloc().ok_or(WalkErr::AllocFailed)?);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::cell::Cell;

    #[test]
    fn populated_table_installs_without_allocating() {
        assert_eq!(with_allocator(|_| Ok(7), || panic!("unexpected allocation"), |_| panic!()), Ok(7));
    }

    #[test]
    fn another_installer_wins_while_the_spare_is_being_allocated() {
        let attempts = Cell::new(0);
        let freed = Cell::new(None);
        let result = with_allocator(|spare| {
            attempts.set(attempts.get() + 1);
            if spare.is_none() { return Err(WalkErr::AllocFailed); }
            Ok(false)
        }, || Some(0x8000), |pa| freed.set(Some(pa)));
        assert_eq!(result, Ok(false));
        assert_eq!(attempts.get(), 2);
        assert_eq!(freed.get(), Some(0x8000));
    }

    #[test]
    fn structural_conflict_keeps_its_identity_without_allocation() {
        for err in [WalkErr::AlreadyMapped, WalkErr::HitHugeOrBlock] {
            let result = with_allocator(|_| Err::<(), _>(err), || panic!("unexpected allocation"), |_| panic!());
            assert_eq!(result, Err(err));
        }
    }

    #[test]
    fn allocator_failure_after_installing_a_table_is_reported_once() {
        let mut pool = [0x8000].into_iter();
        let mut linked = None;
        let result = with_allocator(|spare| {
            if let Some(pa) = spare.take() {
                assert_eq!(linked.replace(pa), None);
            }
            Err::<(), _>(WalkErr::AllocFailed)
        }, || pool.next(), |_| panic!("linked table was freed as an unused spare"));
        assert_eq!(result, Err(WalkErr::AllocFailed));
        assert_eq!(linked, Some(0x8000));
    }
}
