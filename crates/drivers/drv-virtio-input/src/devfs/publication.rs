use alloc::sync::Arc;
use crate::evdev_queue::MAX_EVDEV;
use super::locking::EvdevLock;
use super::shared::EvdevEndpoint;

/// A minor is reserved before driver-model registration calls into devtmpfs.
/// Completion, rollback and teardown all operate on the same reservation.
struct Publication {
    endpoint: Arc<EvdevEndpoint>,
    model: Option<Arc<drv::Device>>,
}

static SLOTS: EvdevLock<[Option<Publication>; MAX_EVDEV]> =
    EvdevLock::new([const { None }; MAX_EVDEV]);

/// # C: O(1)
pub(crate) fn current_endpoint(id: u32) -> Option<Arc<EvdevEndpoint>> {
    Some(Arc::clone(&SLOTS.lock().get(id as usize)?.as_ref()?.endpoint))
}

/// # C: O(1)
pub(crate) fn model_device(id: u32) -> Option<Arc<drv::Device>> {
    SLOTS.lock().get(id as usize)?.as_ref()?.model.clone()
}

/// # C: O(1)
pub(crate) fn publish_endpoint(endpoint: Arc<EvdevEndpoint>) -> bool {
    let mut slots = SLOTS.lock();
    let Some(slot) = slots.get_mut(endpoint.identity().evdev_id as usize) else { return false; };
    if slot.is_some() { return false; }
    *slot = Some(Publication { endpoint, model: None });
    true
}

/// # C: O(1)
pub(crate) fn attach_model(endpoint: &Arc<EvdevEndpoint>, model: &Arc<drv::Device>) -> bool {
    let mut slots = SLOTS.lock();
    let Some(current) = slots.get_mut(endpoint.identity().evdev_id as usize).and_then(Option::as_mut)
        else { return false; };
    if !Arc::ptr_eq(&current.endpoint, endpoint) || current.model.is_some() { return false; }
    current.model = Some(Arc::clone(model));
    true
}

fn remove(id: u32, matches: impl FnOnce(&Arc<EvdevEndpoint>) -> bool) -> bool {
    let removed = {
        let mut slots = SLOTS.lock();
        let Some(slot) = slots.get_mut(id as usize) else { return false; };
        let Some(current) = slot.as_ref() else { return false; };
        if !matches(&current.endpoint) { return false; }
        slot.take().expect("occupied evdev reservation")
    };
    removed.endpoint.disconnect();
    if let Some(model) = removed.model { drv::device_del(&model); }
    true
}

/// # C: O(open clients + device teardown)
pub(crate) fn unpublish_exact(endpoint: &Arc<EvdevEndpoint>) -> bool {
    remove(endpoint.identity().evdev_id, |current| Arc::ptr_eq(current, endpoint))
}

/// # C: O(open clients + device teardown)
pub(crate) fn unregister_device(device: &input::DeviceHandle) -> bool {
    remove(device.evdev_id, |current| {
        let id = current.identity();
        id.input_id == device.input_id && id.device_key == device.device_key
    })
}

#[cfg(test)]
pub fn unregister_node(id: u32) -> bool { remove(id, |_| true) }
