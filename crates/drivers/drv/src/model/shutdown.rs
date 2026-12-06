use super::{devices, find_driver_on_bus};

/// Quiesce every currently-bound device for reboot/poweroff. This is not
/// hot-unplug: bindings, sysfs state, and devtmpfs nodes remain published
/// because the machine is entering a terminal power transition. Devices are
/// walked in reverse registration order so child/later devices quiet before
/// earlier parent transports.
/// # C: O(N_devices * N_drivers + shutdown)
pub fn shutdown_all() {
    let mut snapshot = devices();
    snapshot.reverse();
    for dev in snapshot {
        let Some(driver_name) = dev.bound() else { continue; };
        if let Some(driver) = find_driver_on_bus(dev.bus, driver_name) {
            klog::write_raw(b"driver_shutdown bus=");
            klog::write_raw(dev.bus.as_bytes());
            klog::write_raw(b" addr=");
            klog::write_raw(dev.addr.as_bytes());
            klog::write_raw(b" driver=");
            klog::write_raw(driver_name.as_bytes());
            klog::write_raw(b"\n");
            driver.shutdown(&dev);
        }
    }
}
