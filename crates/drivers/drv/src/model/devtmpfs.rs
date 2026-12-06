use crate::KResult;

use super::{devices, hotplug, DevtmpfsHook};

/// Replay every live device's devtmpfs publication into a reconciliation hook.
///
/// Linux's devtmpfs is one persistent device-model-backed instance: mounting
/// it again cannot produce a tree that has `/dev/null` but has silently lost
/// an already-registered tty or block device. Our namespace tree can be
/// detached independently of the device registry, so a new mount reconciles
/// from the registry before it is exposed. The hotplug operation guard keeps
/// this replay ordered against `device_del`; otherwise removal could delete a
/// node and a stale replay could add it back afterward.
/// # C: O(N_devices)
pub fn replay_devtmpfs_nodes(reconcile: DevtmpfsHook) -> KResult<()> {
    let _hotplug = hotplug::operation()?;
    for dev in devices() {
        if !dev.lifecycle.is_live() { continue; }
        if let Some(name) = dev.devname.as_deref() {
            reconcile(dev.dev_class, name, dev.dev_t, dev.node_factory.clone());
        }
    }
    Ok(())
}
