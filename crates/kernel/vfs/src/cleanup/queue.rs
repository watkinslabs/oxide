use alloc::{boxed::Box, sync::Arc};
use core::{cell::UnsafeCell, ptr, sync::atomic::{AtomicPtr, Ordering}};
use super::work::{Hooks, TaskWork};

// A static object's address can never be the address of a queued Arc allocation.
static UNRETIRED: u8 = 0;
fn unretired<T>() -> *mut T { ptr::from_ref(&UNRETIRED).cast_mut().cast() }

/// The link and callback reservation are both private to a single final put.
pub(crate) struct Link<T> {
    next: AtomicPtr<T>,
    token: UnsafeCell<Option<Box<dyn TaskWork<T>>>>,
}

// SAFETY: only the winner of the one-way UNRETIRED transition accesses token.
unsafe impl<T> Sync for Link<T> {}

impl<T> Link<T> {
    fn claim(&self) -> Option<Box<dyn TaskWork<T>>> {
        self.next.compare_exchange(unretired(), ptr::null_mut(), Ordering::AcqRel, Ordering::Acquire)
            .expect("object retired twice");
        // SAFETY: no other final put can win this transition, and the owning
        // Arc keeps the Link alive until after this function returns.
        unsafe { (&mut *self.token.get()).take() }
    }
}

/// # Safety
/// The returned link must be a stable, unique field of this object throughout
/// its lifetime. Queue traversal relies on this to recover each transferred Arc.
pub(crate) unsafe trait Linked: Sized {
    fn link(&self) -> &Link<Self>;
}

pub(crate) struct Deferred<T> {
    head: AtomicPtr<T>,
    hooks: AtomicPtr<Hooks<T>>,
}

impl<T: Linked + Send + Sync + 'static> Deferred<T> {
    pub(crate) const fn new() -> Self {
        Self { head: AtomicPtr::new(ptr::null_mut()), hooks: AtomicPtr::new(ptr::null_mut()) }
    }

    /// Publish a complete immutable executor pair and kick any pre-install work.
    /// # C: O(worker notification)
    pub(crate) fn install(&self, hooks: &'static Hooks<T>) {
        // Paired SC store/load on both sides prevents installation and the
        // first producer each observing that the other has not published yet.
        self.hooks.store(ptr::from_ref(hooks).cast_mut(), Ordering::SeqCst);
        if !self.head.load(Ordering::SeqCst).is_null() { (hooks.wake)(); }
    }

    fn hooks(&self, ordering: Ordering) -> Option<&'static Hooks<T>> {
        // SAFETY: install publishes only immutable static references.
        unsafe { self.hooks.load(ordering).as_ref() }
    }

    /// Reserve task work during object construction. # C: O(1)
    pub(crate) fn new_link(&self) -> Link<T> {
        Link { next: AtomicPtr::new(unretired()), token: UnsafeCell::new(self.hooks(Ordering::Acquire)
            .and_then(|hooks| (hooks.reserve)())) }
    }

    /// Transfer one Arc to task work or the embedded fallback list. # C: O(contention)
    pub(crate) fn retire(&self, object: Arc<T>) {
        let object = match object.link().claim() {
            Some(token) => match token.queue(object) {
                Ok(()) => return,
                Err(object) => object,
            },
            None => object,
        };
        let node = Arc::into_raw(object).cast_mut();
        // The list carries addresses. A producer may have observed a previous
        // allocation at the same address as the current head. Popping a whole
        // batch accepts this ABA without dereferencing that producer's snapshot.
        node.expose_provenance();
        // SAFETY: this producer owns the transferred reference until the CAS installs it.
        let link = unsafe { (&*node).link() };
        let mut head = self.head.load(Ordering::Relaxed);
        loop {
            link.next.store(head, Ordering::Relaxed);
            match self.head.compare_exchange_weak(head, node, Ordering::SeqCst, Ordering::Relaxed) {
                Ok(_) => break,
                Err(current) => head = current,
            }
        }
        if head.is_null() {
            if let Some(hooks) = self.hooks(Ordering::SeqCst) { (hooks.wake)(); }
        }
    }

    /// Detach a whole batch before running any sleepable callbacks. # C: O(batch teardown)
    pub(crate) fn drain(&self, mut cleanup: impl FnMut(Arc<T>)) -> usize {
        let mut next = self.head.swap(ptr::null_mut(), Ordering::Acquire);
        let mut count = 0;
        while !next.is_null() {
            // SAFETY: each published node transferred one Arc and belongs to
            // exactly one detached batch. Recover the live allocation's exposed
            // provenance even if its address was reused during a producer CAS.
            let object = unsafe { Arc::<T>::from_raw(ptr::with_exposed_provenance(next.addr())) };
            next = object.link().next.swap(ptr::null_mut(), Ordering::Relaxed);
            cleanup(object);
            count += 1;
        }
        count
    }
}

#[cfg(test)]
mod tests;
