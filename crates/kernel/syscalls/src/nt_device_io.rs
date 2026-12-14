//! Kernel-owned NT devices: a file open of a device's object name and its
//! control requests. The mount point manager answers from `nt_mount_mgr`
//! over the caller's drive roots; console-device handles go to `nt_condrv`;
//! driver-owned devices and their files go to `nt_driver_io` (`31gi`);
//! an open of the socket device is a socket, whose controls go to `nt_afd`.

#![cfg(target_os = "oxide-kernel")]

extern crate alloc;
use alloc::{sync::Arc, vec, vec::Vec};
use syscall::nt::{NtCall, NtService};

const STATUS_SUCCESS: u64 = 0;
const STATUS_INVALID_PARAMETER: u64 = 0xc000_000d;
const STATUS_ACCESS_VIOLATION: u64 = 0xc000_0005;
const STATUS_OBJECT_NAME_COLLISION: u64 = 0xc000_0035;
const STATUS_OBJECT_NAME_NOT_FOUND: u64 = 0xc000_0034;
const STATUS_INVALID_DEVICE_REQUEST: u64 = 0xc000_0010;
/// Largest buffered control transfer, as for file I/O.
const MAX_CONTROL_BYTES: usize = 16 * 1024 * 1024;

/// The device a file open names: the object path of `attrs`, links
/// followed, when it is a device object. Names that map onto a drive
/// (`/windows/...`) are file paths and skip the object walk. # C: O(depth × N_namespace)
pub(crate) fn device_named(attrs: u64, path: &str, table: &sched::nt_object::NtHandleTable) -> Result<Option<Arc<sched::nt_object::NtObject>>, u64> {
    if !names_object(path) { return Ok(None); }
    let resolved = crate::nt_directory::resolve_object_path(attrs, table)?;
    Ok(sched::nt_object::lookup_object(&resolved, sched::nt_object::NtObjectType::Device))
}

/// File open of a DOS-device object name (`nt_path::names_dos_device_object`,
/// a device interface path): links followed, a device opens as for any
/// device name; anything else fails with `nt_file_status::dos_device_status`.
/// `None` when `raw` is no such name. # C: O(depth × N_namespace)
pub(crate) fn open_dos_device(cur: &sched::Task, output: u64, desired: u32, sharing: u32, options: u32, rejects_existing: bool,
                              attrs: u64, root: u64, raw: &str) -> Option<u64> {
    use crate::nt_file_status::{dos_device_status, DosDeviceObject};
    if root != 0 { return None; }
    let drive = crate::nt_dos_drive::drive_device_index(raw);
    let volume_name = crate::nt_dos_drive::names_volume_device(raw);
    if !crate::nt_path::names_dos_device_object(raw) && !crate::nt_dos_drive::names_physical_drive(raw)
        && drive.is_none() && !volume_name { return None; }
    // A volume link with a suffix is a filesystem path and is respelled on its
    // owning drive. A bare volume name is the volume device itself and needs
    // the filesystem-device handle owner below.
    if volume_name {
        let roots = crate::nt_file_name_vfs::drive_roots();
        if let Some(index) = crate::nt_dos_drive::volume_device_index(raw, &roots) {
            return Some(open_volume(cur, output, desired, options, rejects_existing, index));
        }
        return None;
    }
    if crate::nt_dos_drive::names_physical_drive(raw) {
        if block::registry::snapshot().is_empty() { return Some(STATUS_OBJECT_NAME_NOT_FOUND); }
        if rejects_existing { return Some(STATUS_OBJECT_NAME_COLLISION); }
        let table = cur.thread_group.nt_handles();
        let object = table.new_fs_device_file(sched::nt_object::NtFsDevice::PhysicalDrive, options);
        let Some(handle) = table.insert(object, crate::nt_file_policy::granted_access(desired)) else {
            return Some(STATUS_INVALID_PARAMETER);
        };
        if uaccess::put_user_u64(output, u64::from(handle.raw())).is_err() {
            let _ = table.close(handle);
            return Some(STATUS_INVALID_PARAMETER);
        }
        return Some(STATUS_SUCCESS);
    }
    if let Some(index) = drive {
        if !crate::nt_file_name_vfs::drive_roots().iter().any(|root| root.index == index) { return Some(STATUS_OBJECT_NAME_NOT_FOUND); }
        if rejects_existing { return Some(STATUS_OBJECT_NAME_COLLISION); }
        let table = cur.thread_group.nt_handles();
        let object = table.new_fs_device_file(sched::nt_object::NtFsDevice::Volume(index), options);
        let Some(handle) = table.insert(object, crate::nt_file_policy::granted_access(desired)) else { return Some(STATUS_INVALID_PARAMETER); };
        if uaccess::put_user_u64(output, u64::from(handle.raw())).is_err() {
            let _ = table.close(handle);
            return Some(STATUS_INVALID_PARAMETER);
        }
        return Some(STATUS_SUCCESS);
    }
    let table = cur.thread_group.nt_handles();
    let resolved = match crate::nt_directory::resolve_object_path(attrs, &table) {
        Ok(path) => path,
        Err(status) => return Some(status),
    };
    let object = match sched::nt_object::lookup_as(&resolved, true) {
        Ok(object) => Some(object),
        Err(sched::nt_object::NameLookupError::NameNotFound) => None,
        Err(sched::nt_object::NameLookupError::PathNotFound) => return Some(crate::nt_file_status::STATUS_OBJECT_PATH_NOT_FOUND),
    };
    let found = match &object {
        Some(object) if object.kind() == sched::nt_object::NtObjectType::Device => DosDeviceObject::Device,
        Some(_) => DosDeviceObject::Other,
        None => DosDeviceObject::Missing,
    };
    let status = match (dos_device_status(found), object) {
        (None, Some(device)) => open(cur, output, desired, sharing, options, rejects_existing, device),
        (failed, _) => failed.unwrap_or(STATUS_OBJECT_NAME_NOT_FOUND),
    };
    if status != STATUS_SUCCESS { crate::nt_file::report_open_failure(cur.thread_group.leader_pid().tid as u64, raw, status); }
    Some(status)
}

fn open_volume(cur: &sched::Task, output: u64, desired: u32, options: u32, rejects_existing: bool, index: u8) -> u64 {
    if rejects_existing { return STATUS_OBJECT_NAME_COLLISION; }
    let table = cur.thread_group.nt_handles();
    let object = table.new_fs_device_file(sched::nt_object::NtFsDevice::Volume(index), options);
    let Some(handle) = table.insert(object, crate::nt_file_policy::granted_access(desired)) else { return STATUS_INVALID_PARAMETER; };
    if uaccess::put_user_u64(output, u64::from(handle.raw())).is_err() {
        let _ = table.close(handle);
        return STATUS_INVALID_PARAMETER;
    }
    STATUS_SUCCESS
}

/// Whether open path `path` may name an object-namespace object: names
/// that map onto a drive (`/windows/...`) are file paths. # C: O(1)
pub(crate) fn names_object(path: &str) -> bool {
    !path.strip_prefix(crate::nt_dos_drive::DRIVE_ROOT).is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// Open `device` for a file-open request: it exists, so a create-only
/// disposition collides. A driver-owned device opens a device file
/// (`nt_driver_io`). # C: O(1)
pub(crate) fn open(cur: &sched::Task, output: u64, desired: u32, sharing: u32, options: u32, rejects_existing: bool,
                   device: Arc<sched::nt_object::NtObject>) -> u64 {
    if rejects_existing { return STATUS_OBJECT_NAME_COLLISION; }
    if let Some(path) = device.unix_device() {
        // A native device is not a VFS directory. NT's directory hint is
        // ignored by the device owner, rather than becoming O_DIRECTORY on
        // the backing Unix node (which would reject NUL with EISDIR).
        return crate::nt_file::open_unix_device(cur, output, desired, path, options & !crate::nt_file::FILE_DIRECTORY_FILE, sharing);
    }
    if device.driver_device().is_some() { return crate::nt_driver_io::open(cur, output, desired, sharing, options, &device); }
    let table = cur.thread_group.nt_handles();
    // Every open of the socket device is a new, not yet created socket.
    let object = if sched::nt_object::object_name(&device).as_deref() == Some(sched::nt_object::namespace::MOUNT_MANAGER_DEVICE) {
        table.new_fs_device_file(sched::nt_object::NtFsDevice::MountManager, options)
    } else if sched::nt_object::object_name(&device).as_deref() == Some(sched::nt_object::namespace::AFD_DEVICE) {
        table.new_socket(options)
    } else { device };
    let Some(handle) = table.insert(object, crate::nt_file_policy::granted_access(desired)) else {
        return STATUS_INVALID_PARAMETER;
    };
    if uaccess::put_user_u64(output, u64::from(handle.raw())).is_err() {
        let _ = table.close(handle);
        return STATUS_INVALID_PARAMETER;
    }
    STATUS_SUCCESS
}

/// `NtDeviceIoControlFile`: the handle picks the owner
/// (`nt_device_control::owner`). # C: O(drives + transfer)
pub fn dispatch(call: NtCall) -> Option<u64> {
    use crate::nt_device_control::{owner, unclaimed_file_control, ControlOwner};
    if call.service != NtService::DeviceIoControlFile { return None; }
    let cur = sched::live::current()?;
    if !cur.is_nt_personality() { return None; }
    let table = cur.thread_group.nt_handles();
    let object = table.get(sched::nt_object::NtHandle::from_raw(call.args.a0 as u32), 0);
    let target = owner(object.as_deref());
    let object = match (target, object) {
        (ControlOwner::Fail(status), _) => return Some(status),
        (_, Some(object)) => object,
        (_, None) => return Some(crate::nt_file_status::STATUS_INVALID_HANDLE),
    };
    let mut tail = [0u64; 4];
    for (index, slot) in tail.iter_mut().enumerate() { *slot = crate::nt_dispatch::stack_argument(6 + index)?; }
    let args = [call.args.a0, call.args.a1, call.args.a2, call.args.a3, call.args.a4, call.args.a5];
    let Some(request) = crate::nt_file_sig::device_control(args, tail) else { return Some(STATUS_INVALID_PARAMETER); };
    if let Some(socket) = object.socket().cloned() { return Some(crate::nt_afd::dispatch(&cur, object, socket, &request, call.args.a2)); }
    let access = crate::nt_file_policy::ioctl_access(request.code);
    if let Err(error) = table.get_checked(sched::nt_object::NtHandle::from_raw(call.args.a0 as u32), None, access) { return Some(u64::from(error.status())); }
    // Wine sends filesystem reparse/object controls through
    // NtDeviceIoControlFile as well as NtFsControlFile. Keep the filesystem
    // owner shared; treating these as unclaimed file controls returns
    // STATUS_NOT_SUPPORTED before the reparse contract gets a chance to run.
    if target == ControlOwner::File && crate::nt_file::owns_filesystem_control(request.code) {
        return Some(crate::nt_file::filesystem_control(call));
    }
    if target == ControlOwner::File {
        let report = crate::nt_io_report::IoReport { event: request.event, apc: call.args.a2, apc_context: request.apc_context,
            io_status: request.io_status, buffer: 0 };
        return Some(crate::nt_pipe::fs_control(&cur, &object, request.code, report, request.input, request.input_length as usize,
            request.output, request.output_length as usize).unwrap_or_else(unclaimed_file_control));
    }
    let driver = target == ControlOwner::DriverFile;
    if driver {
        let report = crate::nt_io_report::IoReport { event: request.event, apc: call.args.a2, apc_context: request.apc_context,
            io_status: request.io_status, buffer: 0 };
        return Some(crate::nt_driver_io::control(&cur, &object, request.code, request.input, request.input_length as usize,
            request.output, request.output_length as usize, report));
    }
    let console = object.condrv().cloned();
    let mount_manager = matches!(target, ControlOwner::FsDevice(sched::nt_object::NtFsDevice::MountManager))
        || sched::nt_object::object_name(&object).as_deref() == Some(sched::nt_object::MOUNT_MANAGER_DEVICE);
    let physical_drive = matches!(target, ControlOwner::FsDevice(sched::nt_object::NtFsDevice::PhysicalDrive));
    let volume = match target { ControlOwner::FsDevice(sched::nt_object::NtFsDevice::Volume(index)) => Some(index), _ => None };
    if console.is_none() && !mount_manager && !physical_drive && volume.is_none() {
        return Some(STATUS_INVALID_DEVICE_REQUEST);
    }
    let (input_length, output_length) = (request.input_length as usize, request.output_length as usize);
    if input_length > MAX_CONTROL_BYTES || output_length > MAX_CONTROL_BYTES { return Some(STATUS_INVALID_PARAMETER); }
    let mut input = vec![0u8; input_length];
    if input_length != 0 && uaccess::copy_from_user(&mut input, request.input).is_err() { return Some(STATUS_ACCESS_VIOLATION); }
    if let Some(console) = console {
        let reply = crate::nt_condrv::control(&cur, &console, request.code, input, output_length);
        let output = &reply.output[..reply.output.len().min(output_length)];
        if !output.is_empty() && uaccess::copy_to_user(request.output, output).is_err() { return Some(STATUS_ACCESS_VIOLATION); }
        let status = u64::from(reply.status);
        crate::nt_file::write_io_status(request.io_status, status, reply.information);
        crate::nt_file::signal_io_event(&cur, request.event);
        return Some(status);
    }
    if physical_drive {
        let Some(disk) = block::registry::snapshot().first().cloned() else { return Some(STATUS_OBJECT_NAME_NOT_FOUND); };
        let reply = crate::nt_physical_drive::ioctl(request.code, &input, output_length, &disk);
        if !reply.output.is_empty() && uaccess::copy_to_user(request.output, &reply.output).is_err() { return Some(STATUS_ACCESS_VIOLATION); }
        let status = u64::from(reply.status);
        crate::nt_file::write_io_status(request.io_status, status, reply.output.len() as u64);
        crate::nt_file::signal_io_event(&cur, request.event);
        return Some(status);
    }
    if volume.is_some() {
        let Some(disk) = block::registry::snapshot().first().cloned() else { return Some(STATUS_OBJECT_NAME_NOT_FOUND); };
        let reply = crate::nt_volume_device::ioctl(request.code, output_length, &disk);
        if !reply.output.is_empty() && uaccess::copy_to_user(request.output, &reply.output).is_err() { return Some(STATUS_ACCESS_VIOLATION); }
        let status = u64::from(reply.status);
        if !reply.preserve_io_status { crate::nt_file::write_io_status(request.io_status, status, reply.information); }
        crate::nt_file::signal_io_event(&cur, request.event);
        return Some(status);
    }
    let reply = crate::nt_mount_mgr::ioctl(request.code, &input, output_length,
        &crate::nt_file_name_vfs::drive_roots(), |root, name, cap| read_root_file(&cur, root, name, cap));
    if !reply.output.is_empty() && uaccess::copy_to_user(request.output, &reply.output).is_err() { return Some(STATUS_ACCESS_VIOLATION); }
    let status = u64::from(reply.status);
    // Mount-manager request validation is a preflight: malformed input or an
    // undersized output buffer returns before an IRP is accepted, preserving
    // the caller's IO_STATUS_BLOCK exactly as the native device does.
    if status != u64::from(crate::nt_mount_mgr::STATUS_INVALID_PARAMETER) {
        crate::nt_file::write_io_status(request.io_status, status, reply.output.len() as u64);
    }
    crate::nt_file::signal_io_event(&cur, request.event);
    Some(status)
}

/// At most `cap` bytes of file `name` in directory `root`, one read. # C: O(cap)
pub(crate) fn read_root_file(cur: &sched::Task, root: &str, name: &str, cap: usize) -> Option<Vec<u8>> {
    let mut path = alloc::string::String::from(root.trim_end_matches('/'));
    path.push('/');
    path.push_str(name);
    let lookup = crate::pathresolve::resolve_at_path(crate::pathresolve::AT_FDCWD, &path,
        crate::nt_path::windows_lookup_flags()).ok()?;
    if lookup.inode().file_type() != vfs::FileType::Regular { return None; }
    let cred = crate::pathresolve::file_cred_for(cur)?;
    let file = vfs::file::open_file_path(&lookup, vfs::OpenFlags::O_RDONLY, cred, None).ok()?;
    let mut bytes = vec![0u8; cap];
    let count = file.read(&mut bytes).ok()?;
    bytes.truncate(count);
    Some(bytes)
}
