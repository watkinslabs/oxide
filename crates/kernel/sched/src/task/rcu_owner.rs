//! Single-writer, RCU-borrowed canonical owner.

use alloc::boxed::Box;
use core::sync::atomic::{AtomicPtr, Ordering};

use sync::{LockClass, Namespace, RcuReadGuard, Spinlock};

/// An immutable value published through one atomic pointer.
///
/// Readers borrow without taking the writer lock or retaining the value.
/// Replacement is rare and serialized; the displaced allocation is retired
/// after every overlapping reader has crossed a quiescent state.  This is the
/// same publication shape as VFS dentry bindings and Linux's RCU credential /
/// namespace pointers.
pub(crate) struct RcuOwner<T: Send + Sync + 'static, C: LockClass = Namespace> {
    current: AtomicPtr<T>,
    writer: Spinlock<(), C>,
}

impl<T: Send + Sync + 'static, C: LockClass> RcuOwner<T, C> {
    /// Publish the initial value. # C: O(1)
    pub(crate) fn new(value: T) -> Self {
        Self {
            current: AtomicPtr::new(Box::into_raw(Box::new(value))),
            writer: Spinlock::new(()),
        }
    }

    /// Borrow the immutable current value for the guard's lifetime. # C: O(1)
    #[inline]
    pub(crate) fn read<'a>(&'a self, _guard: &'a RcuReadGuard) -> &'a T {
        let ptr = self.current.load(Ordering::Acquire);
        debug_assert!(!ptr.is_null());
        // SAFETY: construction always publishes a non-null Box. Replacements
        // retire the displaced Box only after every overlapping RCU reader.
        unsafe { &*ptr }
    }

    /// Replace the canonical value and return an owned snapshot of the old
    /// one. The returned clone is for writer-side rollback/accounting; readers
    /// continue borrowing the displaced allocation until its grace period.
    /// # C: O(1) plus deferred destruction
    pub(crate) fn replace(&self, value: T) -> T
    where T: Clone {
        self.update(|old| (value, old.clone()))
    }

    /// Build and publish a replacement while serializing competing writers.
    /// The closure sees the immutable current value and returns the next value
    /// plus its caller result. Readers remain entirely lockless.
    pub(crate) fn update<R>(&self, f: impl FnOnce(&T) -> (T, R)) -> R {
        self.try_update(|old| Ok::<_, core::convert::Infallible>(f(old)))
            .unwrap_or_else(|never| match never {})
    }

    /// Build and publish a replacement, or leave the current publication
    /// untouched when the writer rejects the update. # C: O(1) plus deferred destruction
    pub(crate) fn try_update<R, E>(&self, f: impl FnOnce(&T) -> Result<(T, R), E>) -> Result<R, E> {
        let _writer = self.writer.lock();
        let prev = self.current.load(Ordering::Acquire);
        // SAFETY: the writer lock prevents a concurrent swap and the current
        // allocation cannot be retired until this writer replaces it.
        let (value, result) = f(unsafe { &*prev })?;
        let next = Box::into_raw(Box::new(value));
        let prev = self.current.swap(next, Ordering::AcqRel);
        // SAFETY: this swap transferred the original Box to this writer. No
        // later writer can receive the same pointer, and readers are protected
        // by the grace period.
        let retired = unsafe { Box::from_raw(prev) };
        // A displaced value may hold the last reference to a path, mount
        // namespace or user namespace whose release blocks; RCU callbacks may
        // not, so the drop runs in a worker after the grace period.
        sync::queue_rcu_work(Box::new(move || drop(retired)));
        Ok(result)
    }

    /// Replace an owner that has not been published to readers yet. # C: O(1)
    pub(crate) fn replace_exclusive(&mut self, value: T) -> T {
        let next = Box::into_raw(Box::new(value));
        let prev = *self.current.get_mut();
        *self.current.get_mut() = next;
        // SAFETY: `&mut self` excludes readers and writers, so no grace period
        // is needed for this unpublished-owner replacement.
        unsafe { *Box::from_raw(prev) }
    }

    /// Replace the publication and return its exact owner after every reader
    /// that could still borrow it has left. Terminal teardown uses this when
    /// resource release must precede the next externally visible state.
    /// Caller must not hold an RCU read guard. # C: O(grace period)
    pub(crate) fn replace_after_grace(&self, value: T) -> T {
        let prev = {
            let _writer = self.writer.lock();
            let next = Box::into_raw(Box::new(value));
            self.current.swap(next, Ordering::AcqRel)
        };
        sync::synchronize_rcu();
        // SAFETY: the writer owns the displaced Box, and the completed grace
        // period proves no reader can retain a borrow into it.
        unsafe { *Box::from_raw(prev) }
    }
}

impl<T: Send + Sync + 'static, C: LockClass> Drop for RcuOwner<T, C> {
    fn drop(&mut self) {
        // SAFETY: exclusive destruction of the owner. Task destruction has no
        // new readers; allocations retired by earlier swaps are independent.
        unsafe { drop(Box::from_raw(*self.current.get_mut())); }
    }
}

#[cfg(test)]
mod tests {
    use super::RcuOwner;
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicU32, Ordering};

    struct Probe {
        value: u32,
        drops: Arc<AtomicU32>,
    }

    impl Drop for Probe {
        fn drop(&mut self) { self.drops.fetch_add(1, Ordering::AcqRel); }
    }

    #[test]
    fn replacement_keeps_an_overlapping_read_alive_until_a_grace_period() {
        static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let drops = Arc::new(AtomicU32::new(0));
        let owner: RcuOwner<Probe> = RcuOwner::new(Probe { value: 11, drops: drops.clone() });

        let guard = sync::rcu_read_lock();
        let displaced = owner.read(&guard);
        owner.update(|old| {
            assert_eq!(old.value, 11);
            (Probe { value: 29, drops: drops.clone() }, ())
        });
        assert_eq!(displaced.value, 11, "overlapping reader keeps the old publication");
        assert_eq!(drops.load(Ordering::Acquire), 0, "replacement does not reclaim inline");
        drop(guard);

        // A concurrent test's drainer may hold the queue; wait for every callback queued so far.
        sync::rcu_barrier();
        assert_eq!(drops.load(Ordering::Acquire), 1, "old publication retires after grace");
        let guard = sync::rcu_read_lock();
        assert_eq!(owner.read(&guard).value, 29, "new readers observe the replacement");
        drop(guard);
        drop(owner);
        assert_eq!(drops.load(Ordering::Acquire), 2, "current publication has one owner");
    }
}
