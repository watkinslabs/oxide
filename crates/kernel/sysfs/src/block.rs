// `/sys/block` sysfs tree (drivers-plan D7a). Synthesises the
// Linux-visible per-disk attribute tree from the live
// `block::registry`. Everything is dynamic: dir inodes readdir/lookup
// the registry on each access, so a disk registered after boot
// appears automatically (no eager per-disk devfs key writes).
// Mirrors the `/sys/class/net` dynamic-inode pattern.
//
// Tree:
//   /sys/block/                       (dir: one entry per registered disk)
//   /sys/block/<dev>/                 (per-disk dir)
//     size                            capacity in 512-byte sectors
//     ro                              "0\n" (oxide disks are rw)
//     removable                       "0\n"
//     dev                             "<major>:<minor>\n"
//     uevent                          MAJOR=/MINOR=/DEVNAME=/DEVTYPE=disk
//     device/
//       serial                        block registry identity, if present
//     queue/                          (subdir)
//       logical_block_size            queue canonical topology
//       physical_block_size           queue canonical topology
//       minimum_io_size               queue canonical topology
//       optimal_io_size               queue canonical topology
//       max_write_zeroes_sectors      native WRITE_ZEROES limit
//       max_write_zeroes_unmap_sectors native WRITE_ZEROES unmap limit
//       discard_max_hw_bytes          immutable hardware discard maximum
//       discard_max_bytes             effective discard maximum
//       discard_granularity           device discard alignment unit
//       stable_writes                 immutable stable-write queue feature
//       scheduler                     registered I/O schedulers, active bracketed
//
// Linux gotcha: /sys/block/<dev>/size is ALWAYS reported in 512-byte
// units regardless of the device's logical block size:
//   size_512 = capacity_blocks * block_size / 512.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use vfs::{mk_mode, DirContext, FileOps, FileType, Ino, Inode, InodeBuilder, InodeOps, InodeRef, KResult, VfsError};

use crate::kobject::{make_attr_inode, Attribute, AttrGroup, SysfsOps};
use crate::{DIR_PERM, RO_PERM, RW_PERM};

mod zram;
#[cfg(target_os = "oxide-kernel")]
mod zram_dictionary;

const INO_BLOCK_ROOT: Ino = crate::ids::BLOCK_ROOT;
const INO_DISK_DIR: Ino = crate::ids::BLOCK_DISK_DIR;
const INO_QUEUE_DIR: Ino = crate::ids::BLOCK_QUEUE_DIR;
const INO_DEVICE_DIR: Ino = crate::ids::BLOCK_DEVICE_DIR;
use block::registry::size_512_sectors;

/// `uevent` body for a disk. Linux block uevent env (one var/line).
/// # C: O(1)
fn uevent_body(name: &str, major: u32, minor: u32) -> Vec<u8> {
    alloc::format!("MAJOR={}\nMINOR={}\nDEVNAME={}\nDEVTYPE=disk\n",
        major, minor, name).into_bytes()
}

fn disk_attr(disk: &block::registry::Disk, leaf: &str) -> Option<Vec<u8>> {
    zram::show(disk, leaf).or_else(|| disk_attr_generic(disk, leaf))
}
fn disk_attr_generic(disk: &block::registry::Disk, leaf: &str) -> Option<Vec<u8>> {
    let bs = disk.dev.block_size();
    let (major, minor) = (disk.number.major, disk.number.minor);
    match leaf {
        "size" => {
            let s = size_512_sectors(disk.dev.capacity_blocks(), bs);
            Some(alloc::format!("{}\n", s).into_bytes())
        }
        "ro"        => Some(b"0\n".to_vec()),
        "removable" => Some(b"0\n".to_vec()),
        "dev"       => Some(alloc::format!("{}:{}\n", major, minor).into_bytes()),
        "uevent"    => Some(uevent_body(&disk.name, major, minor)),
        _ => None,
    }
}

/// `/sys/block/<dev>` default attribute group (Linux `disk_attrs`). # C: n/a
const DISK_ATTR_LIST: &[Attribute] = &[
    Attribute { name: "size",      mode: RO_PERM },
    Attribute { name: "ro",        mode: RO_PERM },
    Attribute { name: "removable", mode: RO_PERM },
    Attribute { name: "dev",       mode: RO_PERM },
    // uevent is WRITABLE (Linux disk_uevent): `udevadm trigger` / coldplug
    // writes "add" to it to re-emit the device's uevent after udevd is up. A
    // read-only uevent made coldplug fail EROFS on the first disk, so udevd
    // never received ANY device uevent (no master-of-seat tag → no greeter).
    Attribute { name: "uevent",    mode: RW_PERM },
];
static DISK_GROUP: AttrGroup = AttrGroup { attrs: DISK_ATTR_LIST };
fn disk_group(name: &str) -> &'static AttrGroup { if zram::is_zram(name) { zram::group() } else { &DISK_GROUP } }

/// Per-disk sysfs attributes cannot share a generic `i_ino`: the VFS inode
/// cache and dentry aliases use it as identity.  The registry index is the
/// canonical live disk identity; attribute position is stable within its
/// published kobject group. # C: O(attributes)
fn disk_attr_ino(disk_index: u32, group: &AttrGroup, name: &str) -> KResult<Ino> {
    let slot = group.attrs.iter().position(|attr| attr.name == name)
        .and_then(|slot| u8::try_from(slot).ok())
        .ok_or(VfsError::Enoent)?;
    crate::ids::block_dynamic_attr_ino(disk_index, crate::ids::BlockDynamicAttrClass::Disk, slot)
        .ok_or(VfsError::Enoent)
}

/// Block queue leaves are a separate kobject attribute class. # C: O(attributes)
fn queue_attr_ino(disk_index: u32, name: &str) -> KResult<Ino> {
    let slot = QUEUE_GROUP.attrs.iter().position(|attr| attr.name == name)
        .and_then(|slot| u8::try_from(slot).ok())
        .ok_or(VfsError::Enoent)?;
    crate::ids::block_dynamic_attr_ino(disk_index, crate::ids::BlockDynamicAttrClass::Queue, slot)
        .ok_or(VfsError::Enoent)
}

/// Block device identity leaves are a separate kobject attribute class. # C: O(attributes)
fn device_attr_ino(disk_index: u32, name: &str) -> KResult<Ino> {
    let slot = DEVICE_GROUP.attrs.iter().position(|attr| attr.name == name)
        .and_then(|slot| u8::try_from(slot).ok())
        .ok_or(VfsError::Enoent)?;
    crate::ids::block_dynamic_attr_ino(disk_index, crate::ids::BlockDynamicAttrClass::Device, slot)
        .ok_or(VfsError::Enoent)
}

/// `/sys/block/<dev>/queue` attribute group (Linux `queue_attrs`). # C: n/a
const QUEUE_ATTR_LIST: &[Attribute] = &[
    Attribute { name: "logical_block_size",  mode: RO_PERM },
    Attribute { name: "physical_block_size", mode: RO_PERM },
    Attribute { name: "minimum_io_size",     mode: RO_PERM },
    Attribute { name: "optimal_io_size",     mode: RO_PERM },
    Attribute { name: "max_write_zeroes_sectors", mode: RO_PERM },
    Attribute { name: "max_write_zeroes_unmap_sectors", mode: RO_PERM },
    Attribute { name: "discard_max_hw_bytes", mode: RO_PERM },
    Attribute { name: "discard_max_bytes", mode: RW_PERM },
    Attribute { name: "discard_granularity", mode: RO_PERM },
    Attribute { name: "stable_writes", mode: RO_PERM },
    Attribute { name: "write_cache", mode: RW_PERM },
    Attribute { name: "scheduler", mode: RW_PERM },
];
static QUEUE_GROUP: AttrGroup = AttrGroup { attrs: QUEUE_ATTR_LIST };

/// `/sys/block/<dev>/device` identity leaves for block devices with a registry
/// serial. # C: n/a
const DEVICE_ATTR_LIST: &[Attribute] = &[
    Attribute { name: "serial", mode: RO_PERM },
];
static DEVICE_GROUP: AttrGroup = AttrGroup { attrs: DEVICE_ATTR_LIST };

/// `sysfs_ops` for a `/sys/block/<dev>` kobject — `show` renders each disk
/// attribute fresh from the live `block::registry`. # C: O(1)
struct DiskKobj { name: String }
impl SysfsOps for DiskKobj {
    fn show(&self, attr: &str) -> KResult<Vec<u8>> {
        let disk = block::registry::by_name(&self.name).ok_or(VfsError::Enodev)?;
        disk_attr(&disk, attr).ok_or(VfsError::Enoent)
    }

    /// Writing "add"/"change"/"remove" to `uevent` re-emits the disk's uevent
    /// (Linux `uevent_store` → `kobject_synth_uevent`). This is what `udevadm
    /// trigger` (coldplug) does to replay device events after udevd starts.
    /// # C: O(1)
    fn store(&self, attr: &str, buf: &[u8]) -> KResult<usize> {
        if let Some(result) = zram::store(&self.name, attr, buf) { return result; }
        if attr != "uevent" {
            return Err(VfsError::Erofs);
        }
        let disk = block::registry::by_name(&self.name).ok_or(VfsError::Enoent)?;
        let (major, minor) = (disk.number.major, disk.number.minor);
        let devpath = alloc::format!("/devices/virtual/block/{}", disk.name);
        let devname = alloc::format!("DEVNAME={}", disk.name);
        let maj = alloc::format!("MAJOR={}", major);
        let min = alloc::format!("MINOR={}", minor);
        ::netlink::emit_uevent_with_env(
            crate::uevent_action(buf),
            &devpath,
            "block",
            &[&devname, &maj, &min, "DEVTYPE=disk"],
        );
        Ok(buf.len())
    }
}

/// `queue/scheduler` render. No elevator is registered, so the active choice
/// is the bracketed `none` and the list that follows it is empty — the shape
/// `elv_iosched_show` produces for a queue with no scheduler and an empty
/// elevator list, trailing space included. # C: O(1)
fn scheduler_show() -> Vec<u8> { b"[none] \n".to_vec() }

/// `queue/scheduler` write. Only the name of a registered scheduler is
/// accepted, and `none` is always one; every other name is `EINVAL`, which is
/// what a switch to an unknown elevator reports. # C: O(len)
fn scheduler_store(buf: &[u8]) -> KResult<usize> {
    let text = core::str::from_utf8(buf).map_err(|_| VfsError::Einval)?.trim();
    if text == "none" { Ok(buf.len()) } else { Err(VfsError::Einval) }
}

/// `sysfs_ops` for a `/sys/block/<dev>/queue` kobject. Every value comes from
/// the device's one canonical queue-topology record. # C: O(1)
struct QueueKobj { name: String }
impl SysfsOps for QueueKobj {
    fn show(&self, attr: &str) -> KResult<Vec<u8>> {
        QUEUE_GROUP.find(attr).ok_or(VfsError::Enoent)?;
        if attr == "scheduler" { return Ok(scheduler_show()); }
        if attr == "write_cache" {
            let mode = block::registry::write_cache(&self.name).map_err(|_| VfsError::Enodev)?;
            return Ok(if mode { b"write back\n".to_vec() } else { b"write through\n".to_vec() });
        }
        let limits = block::registry::queue_limits(&self.name).map_err(|_| VfsError::Einval)?;
        let value = limits.sysfs_value(attr).ok_or(VfsError::Enoent)?;
        Ok(alloc::format!("{}\n", value).into_bytes())
    }
    fn store(&self, attr: &str, buf: &[u8]) -> KResult<usize> {
        if attr == "scheduler" { return scheduler_store(buf); }
        if attr == "write_cache" {
            let text = core::str::from_utf8(buf).map_err(|_| VfsError::Einval)?.trim();
            let write_back = match text {
                "write back" => true,
                "write through" | "none" => false,
                _ => return Err(VfsError::Einval),
            };
            block::registry::set_write_cache(&self.name, write_back).map_err(|error| match error {
                block::BlockError::Eopnotsupp => VfsError::Eopnotsupp,
                _ => VfsError::Einval,
            })?;
            return Ok(buf.len());
        }
        if attr != "discard_max_bytes" { return Err(VfsError::Erofs); }
        let bytes = core::str::from_utf8(buf).ok().and_then(|text| text.trim().parse::<u64>().ok()).ok_or(VfsError::Einval)?;
        block::registry::set_discard_max_bytes(&self.name, bytes).map_err(|_| VfsError::Einval)?;
        Ok(buf.len())
    }
}

/// `sysfs_ops` for `/sys/block/<dev>/device`. # C: O(1)
struct DeviceKobj { name: String }
impl SysfsOps for DeviceKobj {
    fn show(&self, attr: &str) -> KResult<Vec<u8>> {
        DEVICE_GROUP.find(attr).ok_or(VfsError::Enoent)?;
        let disk = block::registry::by_name(&self.name).ok_or(VfsError::Enodev)?;
        let serial = disk.serial.as_ref().ok_or(VfsError::Enoent)?;
        Ok(alloc::format!("{}\n", serial).into_bytes())
    }
}

/// `/sys/block` directory — readdir/lookup enumerates the live
/// `block::registry`. One entry per registered disk.
struct SysBlockOps;
impl InodeOps for SysBlockOps {
    fn lookup(&self, _inode: &Inode, name: &str) -> KResult<vfs::InodeHold> {
        if block::registry::by_name(name).is_some() {
            return Ok(vfs::InodeHold::adopt(make_disk_dir_inode(String::from(name))));
        }
        Err(VfsError::Enoent)
    }
}
impl FileOps for SysBlockOps {
    /// kernfs / procfs attributes always install a `->poll`. # C: O(1)
    fn can_poll(&self, _file: &vfs::File) -> bool { true }
    fn iterate(&self, inode: &Inode, ctx: &mut DirContext) -> KResult<()> {
        let disks = block::registry::snapshot();
        crate::readdir::emit_names(inode, ctx, disks.iter().map(|d| d.name.as_str()),
            FileType::Directory)
    }
}
pub(crate) fn make_sys_block_inode() -> InodeRef {
    InodeBuilder::new(INO_BLOCK_ROOT, mk_mode(FileType::Directory, DIR_PERM),
        Arc::new(SysBlockOps), Arc::new(SysBlockOps)).build()
}

/// `/sys/block/<dev>` directory — per-disk attribute set + `queue/`.
struct DiskDirData { name: String }

struct DiskDirOps;
impl InodeOps for DiskDirOps {
    fn lookup(&self, inode: &Inode, name: &str) -> KResult<vfs::InodeHold> {
        let d = inode.private::<DiskDirData>().ok_or(VfsError::Einval)?;
        if name == "queue" {
            return Ok(vfs::InodeHold::adopt(make_queue_dir_inode(d.name.clone())));
        }
        if name == "device" {
            let disk = block::registry::by_name(&d.name).ok_or(VfsError::Enoent)?;
            if disk.serial.is_none() { return Err(VfsError::Enoent); }
            return Ok(vfs::InodeHold::adopt(make_device_dir_inode(d.name.clone())));
        }
        // `subsystem` symlink → /sys/class/block: sd-device reads it (basename)
        // for SUBSYSTEM (60§6.2). Correct depth for /sys/devices/virtual/block/
        // <name>/subsystem (the DEVPATH udev processes).
        if name == "subsystem" {
            return Ok(vfs::InodeHold::adopt(crate::make_symlink_inode(b"../../../../class/block".to_vec())));
        }
        let disk = block::registry::by_name(&d.name).ok_or(VfsError::Enoent)?;
        let group = disk_group(&d.name);
        let attr = group.find(name).ok_or(VfsError::Enoent)?;
        let ops: Arc<dyn SysfsOps> = Arc::new(DiskKobj { name: d.name.clone() });
        Ok(vfs::InodeHold::adopt(make_attr_inode(attr, ops, disk_attr_ino(disk.index, group, name)?)))
    }
}
impl FileOps for DiskDirOps {
    fn iterate(&self, inode: &Inode, ctx: &mut DirContext) -> KResult<()> {
        let d = inode.private::<DiskDirData>().ok_or(VfsError::Einval)?;
        let group = disk_group(&d.name);
        let mut es = crate::readdir::DirEntries::new(inode);
        for attr in group.attrs.iter() { es.push(attr.name, FileType::Regular); }
        es.push("queue", FileType::Directory);
        // `device/` exists only for a disk carrying a serial; the lookup that
        // resolves the ino enforces that, so no separate predicate is needed.
        es.push("device", FileType::Directory);
        es.push("subsystem", FileType::Symlink);
        es.emit(ctx)
    }
}
fn make_disk_dir_inode(name: String) -> InodeRef {
    InodeBuilder::new(INO_DISK_DIR, mk_mode(FileType::Directory, DIR_PERM),
        Arc::new(DiskDirOps), Arc::new(DiskDirOps))
        .private(Arc::new(DiskDirData { name }))
        .build()
}

/// `/sys/block/<dev>/device` directory — identity attrs from registry serial.
struct DeviceDirData { name: String }

struct DeviceDirOps;
impl InodeOps for DeviceDirOps {
    fn lookup(&self, inode: &Inode, name: &str) -> KResult<vfs::InodeHold> {
        let d = inode.private::<DeviceDirData>().ok_or(VfsError::Einval)?;
        let disk = block::registry::by_name(&d.name).ok_or(VfsError::Enoent)?;
        let attr = DEVICE_GROUP.find(name).ok_or(VfsError::Enoent)?;
        let ops: Arc<dyn SysfsOps> = Arc::new(DeviceKobj { name: d.name.clone() });
        Ok(vfs::InodeHold::adopt(make_attr_inode(attr, ops, device_attr_ino(disk.index, name)?)))
    }
}
impl FileOps for DeviceDirOps {
    fn iterate(&self, inode: &Inode, ctx: &mut DirContext) -> KResult<()> {
        crate::readdir::emit_names(inode, ctx, DEVICE_GROUP.attrs.iter().map(|a| a.name),
            FileType::Regular)
    }
}
fn make_device_dir_inode(name: String) -> InodeRef {
    InodeBuilder::new(INO_DEVICE_DIR, mk_mode(FileType::Directory, DIR_PERM),
        Arc::new(DeviceDirOps), Arc::new(DeviceDirOps))
        .private(Arc::new(DeviceDirData { name }))
        .build()
}

/// `/sys/block/<dev>/queue` directory — block-queue limits.
struct QueueDirData { name: String }

struct QueueDirOps;
impl InodeOps for QueueDirOps {
    fn lookup(&self, inode: &Inode, name: &str) -> KResult<vfs::InodeHold> {
        let d = inode.private::<QueueDirData>().ok_or(VfsError::Einval)?;
        let disk = block::registry::by_name(&d.name).ok_or(VfsError::Enoent)?;
        let attr = QUEUE_GROUP.find(name).ok_or(VfsError::Enoent)?;
        let ops: Arc<dyn SysfsOps> = Arc::new(QueueKobj { name: d.name.clone() });
        Ok(vfs::InodeHold::adopt(make_attr_inode(attr, ops, queue_attr_ino(disk.index, name)?)))
    }
}
impl FileOps for QueueDirOps {
    fn iterate(&self, inode: &Inode, ctx: &mut DirContext) -> KResult<()> {
        crate::readdir::emit_names(inode, ctx, QUEUE_GROUP.attrs.iter().map(|a| a.name),
            FileType::Regular)
    }
}
fn make_queue_dir_inode(name: String) -> InodeRef {
    InodeBuilder::new(INO_QUEUE_DIR, mk_mode(FileType::Directory, DIR_PERM),
        Arc::new(QueueDirOps), Arc::new(QueueDirOps))
        .private(Arc::new(QueueDirData { name }))
        .build()
}

/// Register the dynamic `/sys/block` directory in sysfs's own tree.
/// Called from `sysfs::init`. The per-disk + queue dirs are
/// synthesised on demand, so disks registered after boot appear with
/// no further work.
const INO_VIRT_BLOCK: Ino = crate::ids::BLOCK_VIRT;
const INO_CLASS_BLOCK: Ino = crate::ids::BLOCK_CLASS;
const INO_CLASS_LINK: Ino = crate::ids::BLOCK_CLASS_LINK;

/// `/sys/devices/virtual/block` — the canonical location of the per-disk dirs
/// that block uevent DEVPATHs resolve to (60§6.3a). Reuses `SysBlockOps` so
/// each `<name>` resolves to the same disk dir as `/sys/block/<name>`.
fn make_sys_devices_virtual_block_inode() -> InodeRef {
    InodeBuilder::new(INO_VIRT_BLOCK, mk_mode(FileType::Directory, DIR_PERM),
        Arc::new(SysBlockOps), Arc::new(SysBlockOps)).build()
}

/// `/sys/class/block` — directory of symlinks to each disk's canonical dir
/// (Linux `block_class`). sd-device enumerates the block class through here.
struct SysClassBlockOps;
impl InodeOps for SysClassBlockOps {
    fn lookup(&self, _inode: &Inode, name: &str) -> KResult<vfs::InodeHold> {
        if block::registry::by_name(name).is_none() { return Err(VfsError::Enoent); }
        let mut target = String::from("../../devices/virtual/block/");
        target.push_str(name);
        Ok(vfs::InodeHold::adopt(crate::make_symlink_inode_ino(target.into_bytes(), INO_CLASS_LINK)))
    }
}
impl FileOps for SysClassBlockOps {
    /// kernfs / procfs attributes always install a `->poll`. # C: O(1)
    fn can_poll(&self, _file: &vfs::File) -> bool { true }
    fn iterate(&self, inode: &Inode, ctx: &mut DirContext) -> KResult<()> {
        let disks = block::registry::snapshot();
        crate::readdir::emit_names(inode, ctx, disks.iter().map(|d| d.name.as_str()),
            FileType::Symlink)
    }
}
fn make_sys_class_block_inode() -> InodeRef {
    InodeBuilder::new(INO_CLASS_BLOCK, mk_mode(FileType::Directory, DIR_PERM),
        Arc::new(SysClassBlockOps), Arc::new(SysClassBlockOps)).build()
}

#[cfg(target_os = "oxide-kernel")]
fn invalidate_block_paths(name: &str) {
    for path in ["/sys/block/", "/sys/devices/virtual/block/", "/sys/class/block/"] {
        let full = alloc::format!("{}{}", path, name);
        crate::drop_cached(&full);
    }
}

/// # C: O(1)
pub fn init() {
    crate::register("/sys/block", make_sys_block_inode());
    // 60§6.3a: the real per-disk dirs udev's DEVPATH resolves to + the class
    // index sd-device enumerates. Without these, block-device uevents named a
    // /sys path that did not exist and udevd processed no disk.
    crate::register("/sys/devices/virtual/block", make_sys_devices_virtual_block_inode());
    crate::register("/sys/class/block", make_sys_class_block_inode());
    #[cfg(target_os = "oxide-kernel")]
    block::registry::set_remove_hook(invalidate_block_paths);
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod zram_tests;
