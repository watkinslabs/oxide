use core::sync::atomic::{AtomicUsize, Ordering};

/// Intrusive callback header shared by task-work owners. # C: O(1)
#[repr(C)]
pub struct TaskWorkLink {
    next: AtomicUsize,
    dispatch: unsafe fn(*mut TaskWorkLink, *const ()),
}

impl TaskWorkLink {
    /// Create an unpublished callback header. # C: O(1)
    pub const fn new(dispatch: unsafe fn(*mut TaskWorkLink, *const ())) -> Self {
        Self { next: AtomicUsize::new(0), dispatch }
    }

    /// Set the unpublished link target before queue publication. # C: O(1)
    pub fn set_next(&self, next: usize) { self.next.store(next, Ordering::Relaxed); }

    /// Detach and clear the next link after queue ownership transfers. # C: O(1)
    pub fn take_next(&self) -> usize { self.next.swap(0, Ordering::Relaxed) }

    /// Run or cancel the callback after detaching it from its queue.
    /// # Safety
    /// `link` must be this live header under exclusive detached-queue ownership;
    /// non-null `context` must satisfy the callback's documented context type.
    /// # C: callback-specific
    pub unsafe fn dispatch(link: *mut Self, context: *const ()) {
        // SAFETY: caller supplies the live header and callback context contract.
        unsafe { ((*link).dispatch)(link, context); }
    }
}
