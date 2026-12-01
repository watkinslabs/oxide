use alloc::{boxed::Box, sync::Arc};

/// Transfers the retiring object to the current task's callback queue.
pub trait TaskWork<T>: Send + Sync {
    /// Return the same object if the current task cannot run its cleanup.
    /// # C: O(1)
    fn queue(self: Box<Self>, object: Arc<T>) -> Result<(), Arc<T>>;
}

/// Immutable executor pair, published together from static kernel storage.
pub struct Hooks<T> {
    pub(super) reserve: fn() -> Option<Box<dyn TaskWork<T>>>,
    pub(super) wake: fn(),
}

impl<T> Hooks<T> {
    /// Bind object construction and the process worker kick. # C: O(1)
    pub const fn new(reserve: fn() -> Option<Box<dyn TaskWork<T>>>, wake: fn()) -> Self {
        Self { reserve, wake }
    }
}
