//! Handle-level driver-host objects: the payload an `NtObject` carries for
//! a device manager, a driver-owned device, an open device file or an IRP
//! handed to the host, and their constructors.

use alloc::sync::{Arc, Weak};
use core::sync::atomic::{AtomicBool, Ordering};
use sync::Spinlock;
use super::super::{NtEvent, NtObject, NtObjectType};
use super::{NtDeviceManager, NtIrp};

/// A driver-owned device: a weak link to its manager, cut on delete.
pub struct NtDriverDevice { manager: Weak<NtDeviceManager>, deleted: AtomicBool }

impl NtDriverDevice {
    /// Managing host's manager while the device is not deleted. # C: O(1)
    pub fn manager(&self) -> Option<Arc<NtDeviceManager>> {
        if self.deleted.load(Ordering::Acquire) { None } else { self.manager.upgrade() }
    }
    /// Cut the manager link; true when it was live. # C: O(1)
    pub(super) fn mark_deleted(&self) -> bool { !self.deleted.swap(true, Ordering::AcqRel) }
}

/// One open of a driver-owned device.
pub struct NtDeviceFile { device: Arc<NtObject>, options: u32, closed: AtomicBool }

impl NtDeviceFile {
    /// Device object this file was opened on. # C: O(1)
    pub fn device(&self) -> &Arc<NtObject> { &self.device }
    /// Create options of the open (`FILE_SYNCHRONOUS_IO_*`). # C: O(1)
    pub fn options(&self) -> u32 { self.options }
    /// Manager of the device while it is not deleted. # C: O(1)
    pub fn manager(&self) -> Option<Arc<NtDeviceManager>> { self.device.driver_device()?.manager() }
    /// Mark closed; true the first time. # C: O(1)
    pub(super) fn mark_closed(&self) -> bool { !self.closed.swap(true, Ordering::AcqRel) }
}

/// What a driver-host handle refers to.
#[derive(Clone)]
pub enum DriverObject {
    Manager(Arc<NtDeviceManager>),
    Device(Arc<NtDriverDevice>),
    File(Arc<NtDeviceFile>),
    Irp(Arc<NtIrp>),
}

impl NtObject {
    fn new_driver(kind: NtObjectType, id: u64, payload: DriverObject, event: Option<Arc<NtEvent>>) -> Arc<Self> {
        Arc::new(Self { kind, id, event, semaphore: None, mutant: None, timer: None, completion: None, activation: None, token: None, job: None, pipe: None, pipe_endpoint: None, file: None, file_info: None, section: None, symbolic_link: None, task: None, file_share: None, delete_on_close: None, desktop: None, keyed_event: None, handle_refs: core::sync::atomic::AtomicU32::new(0), file_completion: Spinlock::new(super::super::object::FileCompletion::NONE), dir_query: Spinlock::new(super::super::object::DirState::NEW), condrv: None, driver: Some(payload), registry_key: None })
    }
    /// A device-manager handle object; waits observe its queue. # C: O(1)
    pub fn new_device_manager(id: u64, manager: Arc<NtDeviceManager>) -> Arc<Self> {
        let sync = manager.sync();
        Self::new_driver(NtObjectType::DeviceManager, id, DriverObject::Manager(manager), Some(sync))
    }
    pub(super) fn new_driver_device(id: u64, manager: Weak<NtDeviceManager>) -> Arc<Self> {
        Self::new_driver(NtObjectType::Device, id, DriverObject::Device(Arc::new(NtDriverDevice { manager, deleted: AtomicBool::new(false) })), None)
    }
    pub(super) fn new_device_file(id: u64, device: Arc<NtObject>, options: u32) -> Arc<Self> {
        Self::new_driver(NtObjectType::File, id, DriverObject::File(Arc::new(NtDeviceFile { device, options, closed: AtomicBool::new(false) })), None)
    }
    /// A host handle object for IRP `irp`. # C: O(1)
    pub fn new_irp_handle(id: u64, irp: Arc<NtIrp>) -> Arc<Self> {
        Self::new_driver(NtObjectType::IoRequest, id, DriverObject::Irp(irp), None)
    }

    /// Driver-host payload. # C: O(1)
    pub fn driver(&self) -> Option<&DriverObject> { self.driver.as_ref() }
    /// Device manager behind a manager handle. # C: O(1)
    pub fn device_manager(&self) -> Option<&Arc<NtDeviceManager>> {
        match self.driver.as_ref()? { DriverObject::Manager(manager) => Some(manager), _ => None }
    }
    /// Driver-owned device behind a device object. # C: O(1)
    pub fn driver_device(&self) -> Option<&Arc<NtDriverDevice>> {
        match self.driver.as_ref()? { DriverObject::Device(device) => Some(device), _ => None }
    }
    /// Open device file behind a file handle. # C: O(1)
    pub fn device_file(&self) -> Option<&Arc<NtDeviceFile>> {
        match self.driver.as_ref()? { DriverObject::File(file) => Some(file), _ => None }
    }
    /// IRP behind a host IRP handle. # C: O(1)
    pub fn irp(&self) -> Option<&Arc<NtIrp>> {
        match self.driver.as_ref()? { DriverObject::Irp(irp) => Some(irp), _ => None }
    }
}
