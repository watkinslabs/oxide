extern crate alloc;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use vfs::{default_file_ops, mk_mode, DirContext, FileOps, FileType, Inode, InodeBuilder, InodeOps, InodeRef, KResult, VfsError};

use crate::kobject::{make_attr_inode, Attribute, AttrGroup, SysfsOps};
use crate::{DIR_PERM, LNK_PERM, RO_PERM, RW_PERM};

use super::ids::{INO_ATTR, INO_DEVICE_DIR, INO_DEVICE_POWER, INO_SYMLINK};
use super::index::dev_devpath;

const DEV_ATTR: Attribute = Attribute { name: "dev", mode: RO_PERM };
const WAKEUP_ATTR: Attribute = Attribute { name: "wakeup", mode: RW_PERM };
const PCI_RESOURCE_NAMES: [&str; 6] = ["resource0", "resource1", "resource2", "resource3", "resource4", "resource5"];

pub(super) fn modalias(dev: &drv::Device) -> String {
    if dev.bus == "pci" {
        let base = (dev.class >> 16) & 0xff;
        let sub = (dev.class >> 8) & 0xff;
        let pi = dev.class & 0xff;
        let ident = dev.pci.unwrap_or_default();
        alloc::format!(
            "pci:v{:08X}d{:08X}sv{:08X}sd{:08X}bc{:02X}sc{:02X}i{:02X}",
            dev.vendor_id as u32, dev.device_id as u32,
            ident.subsystem_vendor as u32, ident.subsystem_device as u32,
            base, sub, pi)
    } else if dev.bus == "virtio" {
        alloc::format!("virtio:d{:08x}", dev.device_id as u32)
    } else {
        alloc::format!("platform:{}", dev.addr)
    }
}

pub(super) fn dev_uevent_env(dev: &drv::Device) -> Vec<String> {
    let mut env = Vec::new();
    if dev.bus == "pci" {
        env.push(alloc::format!("PCI_ID={:04X}:{:04X}", dev.vendor_id, dev.device_id));
        env.push(alloc::format!("PCI_SLOT_NAME={}", dev.addr));
    }
    if let Some((major, minor)) = dev.dev_t {
        env.push(alloc::format!("MAJOR={}", major));
        env.push(alloc::format!("MINOR={}", minor));
    }
    if let Some(name) = dev.devname.as_ref() {
        env.push(alloc::format!("DEVNAME={}", name));
    }
    if dev.bus != "input" {
        env.extend(dev.uevent_env.iter().cloned());
    }
    // Block disks: udev block rules key on DEVTYPE (60§6.3a). Whole-disk nodes
    // are DEVTYPE=disk (partitions would be =partition; v1 has no partitions).
    if dev.bus == "block" {
        env.push(String::from("DEVTYPE=disk"));
    }
    // MODALIAS comes from a bus's uevent callback; a class device (misc,
    // mem, rtc, tty, ...) has no bus and reports none.
    if is_nesting_bus(dev.bus) {
        env.push(alloc::format!("MODALIAS={}", modalias(dev)));
    }
    if let Some(drvname) = dev.bound() {
        env.push(alloc::format!("DRIVER={}", drvname));
    }
    env
}

fn pci_resource_index(leaf: &str) -> Option<u8> {
    let suffix = leaf.strip_prefix("resource")?;
    if suffix.len() != 1 {
        return None;
    }
    let b = suffix.as_bytes()[0];
    if !(b'0'..=b'5').contains(&b) {
        return None;
    }
    Some(b - b'0')
}

pub(super) fn dev_attr(dev: &drv::Device, leaf: &str) -> Option<Vec<u8>> {
    match leaf {
        "vendor" => Some(alloc::format!("0x{:04x}\n", dev.vendor_id).into_bytes()),
        "device" => Some(alloc::format!("0x{:04x}\n", dev.device_id).into_bytes()),
        "class"  => Some(alloc::format!("0x{:06x}\n", dev.class).into_bytes()),
        "modalias" => Some(alloc::format!("{}\n", modalias(dev)).into_bytes()),
        "driver_override" => {
            Some(match dev.driver_override() {
                Some(name) => alloc::format!("{}\n", name),
                None => String::from("(null)\n"),
            }.into_bytes())
        }
        "dev" => {
            let (major, minor) = dev.dev_t?;
            Some(alloc::format!("{}:{}\n", major, minor).into_bytes())
        }
        "uevent" => {
            let mut s = String::new();
            for entry in dev_uevent_env(dev) {
                s.push_str(&entry);
                s.push('\n');
            }
            Some(s.into_bytes())
        }
        _ => None,
    }
}

/// virtio device default attribute group. # C: n/a
const VIRTIO_DEV_ATTRS: &[Attribute] = &[
    // Linux exposes both transport identity attributes on every virtio device.
    // libdrm follows `/sys/dev/char/<major>:<minor>/device` for a virtio-gpu
    // card and reads `vendor` before selecting a Mesa loader; omitting it
    // makes that discovery fail despite a valid DRM node and parent topology.
    Attribute { name: "vendor", mode: RO_PERM },
    Attribute { name: "device", mode: RO_PERM },
    Attribute { name: "modalias", mode: RO_PERM },
    Attribute { name: "driver_override", mode: RW_PERM },
    Attribute { name: "uevent", mode: RW_PERM },
];
static VIRTIO_DEV_GROUP: AttrGroup = AttrGroup { attrs: VIRTIO_DEV_ATTRS };

/// platform device default attribute group. # C: n/a
const PLATFORM_DEV_ATTRS: &[Attribute] = &[
    Attribute { name: "modalias", mode: RO_PERM },
    Attribute { name: "driver_override", mode: RW_PERM },
    Attribute { name: "uevent", mode: RW_PERM },
];
static PLATFORM_DEV_GROUP: AttrGroup = AttrGroup { attrs: PLATFORM_DEV_ATTRS };

/// The device attribute group for `bus`. # C: O(1)
fn dev_group(bus: &str) -> &'static AttrGroup {
    match bus {
        "virtio" => &VIRTIO_DEV_GROUP,
        "platform" => &PLATFORM_DEV_GROUP,
        _ => &PLATFORM_DEV_GROUP,
    }
}

/// `sysfs_ops` for a `/sys/devices/.../<addr>` device kobject — `show` renders
/// each attribute fresh from the live `drv` registry. # C: O(1)
struct DeviceKobj { device: Arc<drv::Device> }
impl SysfsOps for DeviceKobj {
    fn show(&self, attr: &str) -> KResult<Vec<u8>> {
        dev_canon_exact(&self.device).ok_or(VfsError::Enodev)?;
        dev_attr(&self.device, attr).ok_or(VfsError::Enoent)
    }

    fn store(&self, attr: &str, buf: &[u8]) -> KResult<usize> {
        dev_canon_exact(&self.device).ok_or(VfsError::Enoent)?;
        dev_store(&self.device, attr, buf)
    }
}

/// Bus-independent device attribute writes. # C: O(n)
pub(super) fn dev_store(dev: &drv::Device, attr: &str, buf: &[u8]) -> KResult<usize> {
    match attr {
        "driver_override" => {
            let s = core::str::from_utf8(buf).map_err(|_| VfsError::Einval)?;
            let value = s.trim();
            if value.is_empty() || value == "(null)" {
                dev.set_driver_override(None);
            } else {
                dev.set_driver_override(Some(String::from(value)));
            }
            Ok(buf.len())
        }
        "uevent" => {
            let action = crate::uevent_action(buf);
            let devpath = dev_devpath(dev).ok_or(VfsError::Enoent)?;
            let env = dev_uevent_env(dev);
            let refs: Vec<&str> = env.iter().map(|s| s.as_str()).collect();
            ::netlink::emit_uevent_with_env(action, &devpath, dev.bus, &refs);
            Ok(buf.len())
        }
        _ => Err(VfsError::Erofs),
    }
}

pub(super) fn power_wakeup_show(dev: &drv::Device) -> Option<Vec<u8>> {
    if !dev.can_wakeup() { return None; }
    Some(if dev.may_wakeup() { b"enabled\n".to_vec() } else { b"disabled\n".to_vec() })
}

pub(super) fn power_wakeup_store(dev: &drv::Device, buf: &[u8]) -> KResult<usize> {
    if !dev.can_wakeup() { return Err(VfsError::Einval); }
    let value = core::str::from_utf8(buf).map_err(|_| VfsError::Einval)?.trim();
    let enabled = match value { "enabled" => true, "disabled" => false, _ => return Err(VfsError::Einval) };
    if !dev.set_wakeup_enabled(enabled) { return Err(VfsError::Einval); }
    Ok(buf.len())
}

struct DevicePowerKobj { device: Arc<drv::Device> }
impl SysfsOps for DevicePowerKobj {
    fn show(&self, attr: &str) -> KResult<Vec<u8>> {
        dev_canon_exact(&self.device).ok_or(VfsError::Enodev)?;
        match attr { "wakeup" => power_wakeup_show(&self.device).ok_or(VfsError::Enoent),
            _ => Err(VfsError::Enoent) }
    }

    fn store(&self, attr: &str, buf: &[u8]) -> KResult<usize> {
        dev_canon_exact(&self.device).ok_or(VfsError::Enodev)?;
        match attr { "wakeup" => power_wakeup_store(&self.device, buf), _ => Err(VfsError::Erofs) }
    }
}

struct DevicePowerDirData { device: Arc<drv::Device> }
struct DevicePowerDirOps;
impl InodeOps for DevicePowerDirOps {
    fn lookup(&self, inode: &Inode, name: &str) -> KResult<vfs::InodeHold> {
        let data = inode.private::<DevicePowerDirData>().ok_or(VfsError::Einval)?;
        dev_canon_exact(&data.device).ok_or(VfsError::Enodev)?;
        if name != "wakeup" || !data.device.can_wakeup() { return Err(VfsError::Enoent); }
        let ops: Arc<dyn SysfsOps> = Arc::new(DevicePowerKobj { device: Arc::clone(&data.device) });
        Ok(vfs::InodeHold::adopt(make_attr_inode(&WAKEUP_ATTR, ops, INO_ATTR)))
    }
}
impl FileOps for DevicePowerDirOps {
    fn iterate(&self, inode: &Inode, ctx: &mut DirContext) -> KResult<()> {
        let data = inode.private::<DevicePowerDirData>().ok_or(VfsError::Einval)?;
        dev_canon_exact(&data.device).ok_or(VfsError::Enodev)?;
        let mut entries = crate::readdir::DirEntries::new(inode);
        if data.device.can_wakeup() { entries.push("wakeup", FileType::Regular); }
        entries.emit(ctx)
    }
}

fn make_device_power_inode(device: Arc<drv::Device>) -> InodeRef {
    InodeBuilder::new(INO_DEVICE_POWER, mk_mode(FileType::Directory, DIR_PERM),
        Arc::new(DevicePowerDirOps), Arc::new(DevicePowerDirOps))
        .private(Arc::new(DevicePowerDirData { device })).build()
}

struct DeviceLinkData {
    device: Arc<drv::Device>,
    target: Vec<u8>,
}

struct DeviceLinkOps;
impl InodeOps for DeviceLinkOps {
    fn readlink(&self, inode: &Inode) -> KResult<Vec<u8>> {
        let data = inode.private::<DeviceLinkData>().ok_or(VfsError::Einval)?;
        dev_canon_exact(&data.device).ok_or(VfsError::Enoent)?;
        Ok(data.target.clone())
    }
}

/// A device-owned symlink that dies with its exact registration. # C: O(N)
pub(crate) fn make_device_link_inode(device: Arc<drv::Device>, target: Vec<u8>) -> InodeRef {
    InodeBuilder::new(INO_SYMLINK, mk_mode(FileType::Symlink, LNK_PERM),
        Arc::new(DeviceLinkOps), default_file_ops())
        .size(target.len() as u64)
        .private(Arc::new(DeviceLinkData { device, target }))
        .build()
}

/// Real per-device directory under `/sys/devices/<root>/<addr>`. Holds
/// attribute files + a `driver` symlink when bound.
struct DeviceDirData { device: Arc<drv::Device> }

struct DeviceDirOps;
impl InodeOps for DeviceDirOps {
    fn lookup(&self, inode: &Inode, name: &str) -> KResult<vfs::InodeHold> {
        let data = inode.private::<DeviceDirData>().ok_or(VfsError::Einval)?;
        let dev = &data.device;
        let canon = dev_canon_exact(dev).ok_or(VfsError::Enoent)?;
        if name == "driver" {
            let drvname = dev.bound().ok_or(VfsError::Enoent)?;
            let t = alloc::format!("{}bus/{}/drivers/{}", ups_prefix(&canon), dev.bus, drvname);
            return Ok(vfs::InodeHold::adopt(make_device_link_inode(Arc::clone(dev), t.into_bytes())));
        }
        if name == "subsystem" {
            let t = alloc::format!("{}bus/{}", ups_prefix(&canon), dev.bus);
            return Ok(vfs::InodeHold::adopt(make_device_link_inode(Arc::clone(dev), t.into_bytes())));
        }
        if name == "parent" {
            let parent = drv::device_parent_canon_exact(dev).ok_or(VfsError::Enoent)?;
            let t = alloc::format!("{}{}", ups_prefix(&canon), parent);
            return Ok(vfs::InodeHold::adopt(make_device_link_inode(Arc::clone(dev), t.into_bytes())));
        }
        if name == "drm" && crate::drm::has_parented_minors(dev.bus, &dev.addr) {
            return Ok(vfs::InodeHold::adopt(crate::drm::make_parent_drm_inode(Arc::clone(dev))));
        }
        if name == "input" && crate::input::has_parented_inputs(dev.bus, &dev.addr) {
            return Ok(vfs::InodeHold::adopt(crate::input::make_transport_input_dir(dev.bus, &dev.addr)));
        }
        if name == "net" && crate::net_class::has_parented_net(dev) {
            return Ok(vfs::InodeHold::adopt(crate::net_class::make_parent_net_inode(Arc::clone(dev))));
        }
        if name == "power" { return Ok(vfs::InodeHold::adopt(make_device_power_inode(Arc::clone(dev)))); }
        // Nested child-device directory: a device whose model parent is this
        // one lives *under* it (Linux sysfs topology), e.g. `virtioN` under its
        // PCI function. Only nesting-bus children are placed here; class devices
        // keep their `/sys/devices/virtual/<class>` home.
        if let Some(child) = drv::devices().into_iter().find(|c| {
            c.addr == name
                && is_nesting_bus(c.bus)
                && c.parent() == Some((dev.bus, dev.addr.as_str()))
                && dev_canon_exact(c).is_some()
        }) {
            return Ok(vfs::InodeHold::adopt(make_device_dir_inode(child)));
        }
        if name == "dev" {
            if dev.dev_t.is_none() { return Err(VfsError::Enoent); }
            let ops: Arc<dyn SysfsOps> = Arc::new(DeviceKobj { device: Arc::clone(dev) });
            return Ok(vfs::InodeHold::adopt(make_attr_inode(&DEV_ATTR, ops, INO_ATTR)));
        }
        if dev.bus == "pci" {
            if let Some(bar) = pci_resource_index(name) {
                if !dev.resources.iter().any(|r| r.bar == bar) {
                    return Err(VfsError::Enoent);
                }
                return Ok(vfs::InodeHold::adopt(super::pci_file::make_resource_inode(Arc::clone(dev), bar)));
            }
            return super::pci_file::lookup(dev, name).map(vfs::InodeHold::adopt).ok_or(VfsError::Enoent);
        }
        let attr = dev_group(dev.bus).find(name).ok_or(VfsError::Enoent)?;
        let ops: Arc<dyn SysfsOps> = Arc::new(DeviceKobj { device: Arc::clone(dev) });
        Ok(vfs::InodeHold::adopt(make_attr_inode(attr, ops, INO_ATTR)))
    }
}
impl FileOps for DeviceDirOps {
    fn iterate(&self, inode: &Inode, ctx: &mut DirContext) -> KResult<()> {
        let data = match inode.private::<DeviceDirData>() { Some(d) => d, None => return Err(VfsError::Einval) };
        let dev = &data.device;
        dev_canon_exact(dev).ok_or(VfsError::Enoent)?;
        let bound = dev.bound().is_some();
        let has_parent = dev.parent().is_some();
        let has_dev = dev.dev_t.is_some();
        let mut entries: Vec<(&str, FileType)> = if dev.bus == "pci" {
            super::pci_attrs::visible_attrs(dev).iter()
                .map(|a| (a.name, FileType::Regular))
                .collect()
        } else {
            dev_group(dev.bus).attrs.iter()
                .map(|a| (a.name, FileType::Regular))
                .collect()
        };
        if has_dev {
            entries.push(("dev", FileType::Regular));
        }
        if dev.bus == "pci" {
            for (bar, name) in PCI_RESOURCE_NAMES.iter().enumerate() {
                let bar = bar as u8;
                    if dev.resources.iter().any(|r| r.bar == bar) {
                        entries.push((name, FileType::Regular));
                    }
            }
        }
        entries.push(("subsystem", FileType::Symlink));
        if has_parent {
            entries.push(("parent", FileType::Symlink));
        }
        if crate::drm::has_parented_minors(dev.bus, &dev.addr) {
            entries.push(("drm", FileType::Directory));
        }
        if crate::input::has_parented_inputs(dev.bus, &dev.addr) {
            entries.push(("input", FileType::Directory));
        }
        if crate::net_class::has_parented_net(dev) {
            entries.push(("net", FileType::Directory));
        }
        if bound {
            entries.push(("driver", FileType::Symlink));
        }
        entries.push(("power", FileType::Directory));
        // Nested child-device dirs (owned names; e.g. `virtioN` under a PCI fn).
        let child_names: Vec<String> = drv::devices().into_iter()
            .filter(|c| is_nesting_bus(c.bus)
                && c.parent() == Some((dev.bus, dev.addr.as_str()))
                && dev_canon_exact(c).is_some())
            .map(|c| c.addr.clone())
            .collect();
        // Attrs and nested child dirs share ONE cookie space keyed by name, so
        // the two former ordinal ranges no longer need to be concatenated.
        let mut es = crate::readdir::DirEntries::new(inode);
        for (name, file_type) in entries.iter() { es.push(name, *file_type); }
        for name in child_names.iter() { es.push(name, FileType::Directory); }
        es.emit(ctx)
    }
}
pub(super) fn make_device_dir_inode(device: Arc<drv::Device>) -> InodeRef {
    InodeBuilder::new(INO_DEVICE_DIR, mk_mode(FileType::Directory, DIR_PERM),
        Arc::new(DeviceDirOps), Arc::new(DeviceDirOps))
        .private(Arc::new(DeviceDirData { device }))
        .build()
}

pub(super) fn find_dev(bus: &str, addr: &str) -> Option<Arc<drv::Device>> {
    drv::device_by_addr(bus, addr)
}

/// Buses whose devices live in the dynamic `/sys/devices/{pci0000:00,virtio,
/// platform}` tree (as opposed to `/sys/devices/virtual/<class>`). Only these
/// participate in parent nesting: a PCI-backed virtio function is placed under
/// its PCI parent's directory, exactly like Linux. # C: O(1)
pub(super) fn is_nesting_bus(bus: &str) -> bool {
    matches!(bus, "pci" | "virtio" | "platform")
}

/// Canonical path for one exact model object. Missing or replaced objects and
/// incomplete ancestry fail closed. # C: O(N_devices + depth)
pub(crate) fn dev_canon_exact(dev: &drv::Device) -> Option<String> {
    drv::device_canon_exact(dev)
}

/// `../` sequence that climbs from a device directory at `canon` back to
/// `/sys`, so relative `subsystem`/`driver`/`parent` links resolve at any
/// nesting depth. # C: O(depth)
pub(crate) fn ups_prefix(canon: &str) -> String {
    "../".repeat(canon.split('/').count())
}
