use alloc::sync::Arc;
use core::{ptr::{self, NonNull}, sync::atomic::{AtomicPtr, Ordering}};
use sync::TaskWorkLink;
use super::work::Hooks;

// A static object's address can never be the address of a queued Arc allocation.
static UNRETIRED: u8 = 0;
const fn unretired<T>() -> *mut T { ptr::from_ref(&UNRETIRED).cast_mut().cast() }

/// Intrusive task-work and fallback-queue state for one final put.
#[repr(C)]
pub(crate) struct Link<T> {
    work: TaskWorkLink,
    owner: AtomicPtr<T>,
}

impl<T> Link<T> {
    const fn new() -> Self where T: Linked {
        Self { work: TaskWorkLink::new(run_task::<T>), owner: AtomicPtr::new(unretired()) }
    }

    fn claim(&self) {
        self.owner.compare_exchange(unretired(), ptr::null_mut(), Ordering::AcqRel, Ordering::Acquire)
            .expect("object retired twice");
    }

    fn transfer(&self, object: Arc<T>) -> NonNull<TaskWorkLink> {
        let raw = Arc::into_raw(object).cast_mut();
        self.owner.store(raw, Ordering::Release);
        NonNull::from(&self.work)
    }

    fn raw_owner(&self) -> *mut T {
        let owner = self.owner.load(Ordering::Acquire);
        assert!(!owner.is_null() && owner != unretired(), "retired object lost its owner");
        owner
    }
}

unsafe fn run_task<T: Linked>(work: *mut TaskWorkLink, _context: *const ()) {
    let link = work.cast::<Link<T>>();
    // SAFETY: TaskWorkLink is Link's first repr(C) field and queue ownership
    // proves this callback exclusively owns the transferred Arc reference.
    let owner = unsafe { (*link).owner.swap(ptr::null_mut(), Ordering::AcqRel) };
    assert!(!owner.is_null() && owner != unretired(), "task work lost its owner");
    // SAFETY: transfer published exactly one Arc::into_raw reference here.
    T::finish(unsafe { Arc::from_raw(owner) });
}

/// # Safety
/// The returned link must be a stable, unique field of this object throughout
/// its lifetime. Queue traversal relies on this to recover each transferred Arc.
pub(crate) unsafe trait Linked: Sized {
    fn link(&self) -> &Link<Self>;
    fn finish(object: Arc<Self>);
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

    /// Embed unpublished task-work state during object construction. # C: O(1)
    pub(crate) fn new_link(&self) -> Link<T> {
        Link::new()
    }

    /// Transfer one Arc to task work or the embedded fallback list. # C: O(contention)
    pub(crate) fn retire(&self, object: Arc<T>) {
        let link = NonNull::from(object.link());
        // The Arc transfer below retains the object containing this stable link.
        let link = unsafe { link.as_ref() };
        link.claim();
        let work = link.transfer(object);
        if self.hooks(Ordering::Acquire).is_some_and(|hooks| (hooks.queue)(work).is_ok()) { return; }
        let node = link.raw_owner();
        // The list carries addresses. A producer may have observed a previous
        // allocation at the same address as the current head. Popping a whole
        // batch accepts this ABA without dereferencing that producer's snapshot.
        node.expose_provenance();
        // SAFETY: this producer owns the transferred reference until the CAS installs it.
        let link = unsafe { (&*node).link() };
        let mut head = self.head.load(Ordering::Relaxed);
        loop {
            link.work.set_next(head.addr());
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
            let raw = ptr::with_exposed_provenance_mut::<T>(next.addr());
            // SAFETY: the raw owner is the Arc reference transferred at retirement.
            let object = unsafe { Arc::<T>::from_raw(raw) };
            let link = object.link();
            next = ptr::with_exposed_provenance_mut(link.work.take_next());
            let owner = link.owner.swap(ptr::null_mut(), Ordering::AcqRel);
            assert_eq!(owner, raw, "fallback queue owner mismatch");
            cleanup(object);
            count += 1;
        }
        count
    }
}

#[cfg(test)]
mod tests;
