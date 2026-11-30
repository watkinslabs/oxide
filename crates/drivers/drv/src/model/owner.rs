use alloc::boxed::Box;
use core::any::Any;
use super::Device;

impl Device {
    /// Associate the subsystem object before driver model publication. # C: O(1)
    pub fn with_owner<T: Any + Send + Sync>(mut self, owner: T) -> Self {
        self.owner = Some(Box::new(owner));
        self
    }

    /// Borrow the exact subsystem object for this device lifetime. # C: O(1)
    pub fn owner<T: Any + Send + Sync>(&self) -> Option<&T> {
        self.owner.as_ref()?.downcast_ref()
    }
}
