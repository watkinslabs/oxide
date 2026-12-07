use core::{marker::PhantomData, ptr::NonNull};
use sync::TaskWorkLink;

/// Immutable executor pair, published together from static kernel storage.
pub struct Hooks<T> {
    pub(super) queue: fn(NonNull<TaskWorkLink>) -> Result<(), ()>,
    pub(super) wake: fn(),
    kind: PhantomData<fn(T)>,
}

impl<T> Hooks<T> {
    /// Bind task-work admission and the process-worker fallback kick. # C: O(1)
    pub const fn new(queue: fn(NonNull<TaskWorkLink>) -> Result<(), ()>, wake: fn()) -> Self {
        Self { queue, wake, kind: PhantomData }
    }
}
