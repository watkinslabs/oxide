use alloc::sync::Arc;

use crate::devfs::fileops::make_evdev_inode_for;
use crate::devfs::publication::{attach_model, publish_endpoint, unpublish_exact, unregister_device};
use crate::devfs::shared::EvdevEndpoint;
#[cfg(test)]
use crate::evdev_queue::MAX_EVDEV;
use crate::consts::{EVENT_MINOR_BASE, INPUT_MAJOR};

const INPUT_OBJECT_PREFIX: &str = "input";

fn dispatch_output(
    device: &input::DeviceHandle,
    output: &input::OutputBatch,
) -> bool {
    crate::drain::send_output_batch(device, output).is_ok()
}

pub fn init() {
    devfs::register_dir("/dev/input");
    input::set_evdev_hooks(input::EvdevHooks {
        register: Some(|device| register_device(device, None)),
        unregister: Some(unregister_device),
        push_packet: Some(|id, _, values| crate::evdev_queue::push_packet(id, values)),
    });
    input::set_output_hook(dispatch_output);
}

#[cfg(test)]
pub fn register_node(id: u32, parent: Option<&Arc<drv::Device>>) -> bool {
    if (id as usize) >= MAX_EVDEV {
        return false;
    }
    if let Some(device) = input::device_handle(id) { return register_device(&device, parent); }
    register_endpoint(crate::devfs::shared::test_endpoint(id, u32::MAX - id), parent)
}

pub(crate) fn register_device(device: &input::DeviceHandle, parent: Option<&Arc<drv::Device>>) -> bool {
    register_endpoint(EvdevEndpoint::from_device(device.clone()), parent)
}

fn register_endpoint(
    endpoint: Arc<EvdevEndpoint>,
    parent: Option<&Arc<drv::Device>>,
) -> bool {
    let id = endpoint.identity().evdev_id;
    if !publish_endpoint(Arc::clone(&endpoint)) { return false; }
    if endpoint.device().is_some_and(|device| !device.connected()) {
        let _ = unpublish_exact(&endpoint);
        return false;
    }
    let inode_endpoint = Arc::clone(&endpoint);
    let factory: drv::NodeFactory =
        Arc::new(move || vfs::InodeHold::adopt(make_evdev_inode_for(Arc::clone(&inode_endpoint))));
    let input_id = endpoint.identity().input_id;
    let sysfs_relpath = if parent.is_some() {
        alloc::format!(
            "{INPUT_OBJECT_PREFIX}/{INPUT_OBJECT_PREFIX}{input_id}/event{id}",
        )
    } else {
        alloc::format!("{INPUT_OBJECT_PREFIX}{input_id}/event{id}")
    };
    let mut dev = drv::Device::new("input", alloc::format!("event{id}"), 0, 0, id)
        .with_devnode("input", alloc::format!("input/event{id}"), Some((INPUT_MAJOR, EVENT_MINOR_BASE + id)))
        .with_node_factory(factory)
        .with_sysfs_relpath(sysfs_relpath);
    if let Some(model) = endpoint.device() { dev = dev.with_owner(model.clone()); }
    if let Some(parent) = parent {
        dev = dev.with_parent(parent.bus, parent.addr.clone());
    }
    let candidate = Arc::new(dev);
    let result = match parent {
        Some(parent) => drv::try_device_add_with_parent(candidate, parent),
        None => drv::try_device_add(candidate),
    };
    let dev = match result {
        Ok(dev) => dev,
        Err(_) => {
            let _ = unpublish_exact(&endpoint);
            return false;
        }
    };
    if attach_model(&endpoint, &dev) { return true; }
    drv::device_del(&dev);
    false
}
