//! Which owner answers `NtDeviceIoControlFile` on a handle. Ungated so the
//! status ladder is hosted-tested; `nt_device_io::dispatch` applies it.
//!
//! The handle is resolved before the code is read: a handle that names no
//! object is `STATUS_INVALID_HANDLE`, an object with no file side
//! `STATUS_OBJECT_TYPE_MISMATCH`; a file, pipe end or mailslot end with no
//! control of that code `STATUS_NOT_SUPPORTED`.

use sched::nt_object::{NtFsDevice, NtObject, NtObjectType};
use crate::nt_file_status::{STATUS_INVALID_HANDLE, STATUS_NOT_SUPPORTED, STATUS_OBJECT_TYPE_MISMATCH};

/// Owner of one control request.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) enum ControlOwner {
    /// A socket: `nt_afd`.
    Socket,
    /// A driver-owned device file: `nt_driver_io`.
    DriverFile,
    /// A kernel-owned device (console, mount point manager).
    Device,
    /// A file handle opened on a kernel-owned filesystem device.
    FsDevice(NtFsDevice),
    /// A file-side object whose own controls are pipe controls; any code
    /// the pipe owner does not claim is `STATUS_NOT_SUPPORTED`.
    File,
    /// Failed before any owner runs.
    Fail(u64),
}

/// Owner of a control on `object`, the handle's object or `None` for a
/// handle naming none. # C: O(1)
pub(crate) fn owner(object: Option<&NtObject>) -> ControlOwner {
    let Some(object) = object else { return ControlOwner::Fail(STATUS_INVALID_HANDLE); };
    if object.socket().is_some() { return ControlOwner::Socket; }
    if object.device_file().is_some() { return ControlOwner::DriverFile; }
    if let Some(device) = object.fs_device() { return ControlOwner::FsDevice(device); }
    if object.kind() == NtObjectType::Device { return ControlOwner::Device; }
    if object.overlapped().is_some() { return ControlOwner::File; }
    ControlOwner::Fail(STATUS_OBJECT_TYPE_MISMATCH)
}

/// Status of a file-side control no owner claimed. # C: O(1)
pub(crate) const fn unclaimed_file_control() -> u64 { STATUS_NOT_SUPPORTED }

#[cfg(test)] #[path = "tests/nt_device_control.rs"] mod tests;
