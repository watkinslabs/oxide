// `/sys/class/rtc` — projection of the RTC class. Every decision (attribute
// set, rendering, `wakealarm` and `max_user_freq` writes) belongs to the
// `rtc` crate; this module owns inodes only.

use alloc::string::String;
use alloc::vec::Vec;

use vfs::{KResult, VfsError};

use crate::virtual_class::{self, VirtualClass};

static CLASS: VirtualClass = VirtualClass {
    name: ::rtc::CLASS_NAME,
    devices: device_names,
    attrs: device_attrs,
    links: no_links,
    show: device_show,
    store: device_store,
    uevent_env: device_uevent_env,
    ino_class: crate::ids::RTC_CLASS,
    ino_virtual: crate::ids::RTC_VIRT,
    ino_device: crate::ids::RTC_DIR,
    ino_attr: crate::ids::RTC_ATTR,
    ino_link: crate::ids::RTC_LINK,
};

fn device_names() -> Vec<String> {
    ::rtc::class::ids().into_iter().map(|id| alloc::format!("{}{id}", ::rtc::CLASS_NAME)).collect()
}

fn no_links(_name: &str) -> Vec<(String, String)> { Vec::new() }

fn device_attrs(name: &str) -> Option<Vec<(String, u16)>> {
    let attrs = ::rtc::class::sysfs_attrs(::rtc::class::id_of(name)?)?;
    Some(attrs.into_iter().map(|(a, m)| (String::from(a), m)).collect())
}

fn errno(e: syscall::Errno) -> VfsError { VfsError::from_errno(e.as_i32()) }

fn device_show(name: &str, attr: &str) -> KResult<Vec<u8>> {
    let id = ::rtc::class::id_of(name).ok_or(VfsError::Enoent)?;
    ::rtc::class::sysfs_show(id, attr).map_err(errno)
}

fn device_store(name: &str, attr: &str, buf: &[u8]) -> KResult<usize> {
    let id = ::rtc::class::id_of(name).ok_or(VfsError::Enoent)?;
    ::rtc::class::sysfs_store(id, attr, buf).map_err(errno)
}

fn device_uevent_env(name: &str) -> Option<Vec<String>> { ::rtc::class::uevent_env(::rtc::class::id_of(name)?) }

/// Register `/sys/class/rtc` and `/sys/devices/virtual/rtc`. # C: O(1)
pub fn init() { virtual_class::register(&CLASS); }
