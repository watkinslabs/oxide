use alloc::{boxed::Box, sync::Arc, vec::Vec};
use crate::{InputDeviceKey, InputMetadata, VirtioInputDev, MAX_INPUT_DEVICES};
use crate::locking::InputLock;

/// One installed generation. Both fields share the canonical immutable metadata.
/// Device state is serialized independently of registry membership.
#[derive(Clone)]
pub struct DeviceHandle(pub(crate) Arc<InstalledDevice>);

pub(crate) struct InstalledDevice {
    metadata: Arc<InputMetadata>,
    event: InputLock<Box<VirtioInputDev>>,
}

impl core::ops::Deref for DeviceHandle {
    type Target = InputMetadata;
    fn deref(&self) -> &InputMetadata { &self.0.metadata }
}

impl DeviceHandle {
    /// # C: O(1)
    pub(crate) fn new(dev: Box<VirtioInputDev>) -> Self {
        Self(Arc::new(InstalledDevice { metadata: dev.metadata.clone(), event: InputLock::new(dev) }))
    }
    /// # C: O(contention)
    pub(crate) fn state(&self) -> impl core::ops::DerefMut<Target=Box<VirtioInputDev>> + '_ {
        self.0.event.lock()
    }
    /// # C: O(1)
    pub fn device_key(&self) -> InputDeviceKey { self.device_key }
    /// Whether this installation still admits hardware events.
    /// # C: O(1)
    pub fn connected(&self) -> bool { self.state().connected }
    /// Stop reports while the endpoint still accepts final releases.
    /// # C: O(keys + clients)
    pub fn disconnect(&self) { crate::registry::disconnect(self); }
    /// Publish the evdev endpoint of this installation.
    /// # C: O(device registration)
    pub fn publish_evdev(&self) -> bool { crate::registry::publish_handle(self) }
    /// Withdraw the evdev endpoint of this installation.
    /// # C: O(clients)
    pub fn unpublish_evdev(&self) -> bool { crate::registry::unpublish_handle(self) }
    /// Withdraw this generation without affecting a replacement.
    /// # C: O(N_devices + packet)
    pub fn remove(&self) -> Option<u32> { crate::registry::remove_handle(self) }
    /// Whether key `code` is currently held in this installation's EV_KEY state.
    /// # C: O(contention)
    pub fn key_down(&self, code: u16) -> bool {
        let state = self.state();
        let byte = state.state_bits(crate::uapi::EV_KEY).and_then(|bits| bits.get(usize::from(code) / 8)).copied();
        byte.is_some_and(|byte| byte & (1u8 << (code % 8)) != 0)
    }
    /// Submit to this installation even if its minor has since been reused.
    /// # C: O(packet + clients)
    pub fn report(&self, ev_type: u16, code: u16, value: i32) -> bool {
        crate::registry::report(self, ev_type, code, value)
    }
}

pub(crate) static DEVICES: InputLock<Vec<DeviceHandle>> = InputLock::new(Vec::new());

/// Retain the generation currently assigned to a minor.
/// # C: O(N_devices)
pub fn device_handle(id: u32) -> Option<DeviceHandle> {
    DEVICES.lock().iter().find(|dev| dev.evdev_id == id).cloned()
}

/// Retain the installation currently bound to a hardware identity.
/// # C: O(N_devices)
pub fn device_handle_for_key(key: impl Into<InputDeviceKey>) -> Option<DeviceHandle> {
    let key = key.into();
    DEVICES.lock().iter().find(|dev| dev.device_key == key).cloned()
}

/// # C: O(N_devices)
pub(crate) fn exact(key: InputDeviceKey, input: u32, evdev: u32) -> Option<DeviceHandle> {
    device_handle(evdev).filter(|dev| dev.device_key == key && dev.input_id == input)
}

/// # C: O(MAX_INPUT_DEVICES)
pub(crate) fn handles() -> [Option<DeviceHandle>; MAX_INPUT_DEVICES] {
    let devices = DEVICES.lock();
    core::array::from_fn(|i| devices.get(i).cloned())
}
