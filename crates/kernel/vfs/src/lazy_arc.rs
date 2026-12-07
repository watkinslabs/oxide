//! Optional allocation for an owner whose readers always retain an `Arc`.

use alloc::sync::Arc;
use core::ptr;
use core::sync::atomic::{AtomicPtr, Ordering};

pub(crate) struct LazyArc<T> {
    owner: AtomicPtr<T>,
}

impl<T> LazyArc<T> {
    /// Store an existing owner, or leave initialization to the first reader. # C: O(1)
    pub(crate) fn new(owner: Option<Arc<T>>) -> Self {
        let raw = owner.map_or(ptr::null_mut(), |owner| Arc::into_raw(owner).cast_mut());
        Self { owner: AtomicPtr::new(raw) }
    }

    /// Retain the canonical owner, publishing one when absent. # C: O(1) expected
    pub(crate) fn get_or_init(&self, init: impl FnOnce() -> Arc<T>) -> Arc<T> {
        let mut raw = self.owner.load(Ordering::Acquire);
        if raw.is_null() {
            let candidate = Arc::into_raw(init()).cast_mut();
            match self.owner.compare_exchange(ptr::null_mut(), candidate,
                                              Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => raw = candidate,
                Err(winner) => {
                    // SAFETY: this CAS loser still owns the raw candidate ref.
                    unsafe { drop(Arc::from_raw(candidate)); }
                    raw = winner;
                }
            }
        }
        // SAFETY: the slot retains one strong reference until its own Drop, and
        // this shared borrow keeps the slot alive while the count is acquired.
        unsafe { Arc::increment_strong_count(raw); }
        // SAFETY: the increment above transferred one strong reference here.
        unsafe { Arc::from_raw(raw) }
    }

    /// Borrow the published owner without creating it. The slot's retained
    /// strong reference outlives this shared borrow. # C: O(1)
    pub(crate) fn get(&self) -> Option<&T> {
        let raw = self.owner.load(Ordering::Acquire);
        if raw.is_null() {
            None
        } else {
            // SAFETY: publication installs one retained Arc reference which is
            // released only by `LazyArc::drop`; `&self` keeps the slot alive.
            Some(unsafe { &*raw })
        }
    }
}

impl<T> Drop for LazyArc<T> {
    fn drop(&mut self) {
        let raw = *self.owner.get_mut();
        if !raw.is_null() {
            // SAFETY: exclusive slot destruction releases its retained owner.
            unsafe { drop(Arc::from_raw(raw)); }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::LazyArc;
    use alloc::sync::Arc;
    use alloc::vec::Vec;
    use core::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Barrier;

    #[test]
    fn absent_owner_is_built_once_and_then_shared() {
        let calls = AtomicUsize::new(0);
        let slot = LazyArc::new(None);
        let first = slot.get_or_init(|| { calls.fetch_add(1, Ordering::Relaxed); Arc::new(7) });
        let second = slot.get_or_init(|| { calls.fetch_add(1, Ordering::Relaxed); Arc::new(8) });
        assert_eq!(calls.load(Ordering::Relaxed), 1);
        assert!(Arc::ptr_eq(&first, &second));
        assert_eq!(*second, 7);
    }

    #[test]
    fn racing_initializers_return_the_published_owner() {
        let slot = Arc::new(LazyArc::new(None));
        let barrier = Arc::new(Barrier::new(8));
        let threads: Vec<_> = (0..8).map(|_| {
            let slot = Arc::clone(&slot);
            let barrier = Arc::clone(&barrier);
            std::thread::spawn(move || {
                barrier.wait();
                slot.get_or_init(|| Arc::new(11usize))
            })
        }).collect();
        let owners: Vec<_> = threads.into_iter().map(|thread| thread.join().unwrap()).collect();
        assert!(owners.iter().all(|owner| Arc::ptr_eq(owner, &owners[0])));
    }
}
