//! NT filesystem-information queries: sizes and device class from the owning
//! VFS superblock, volume and attribute records from the drive holding the
//! file (`nt_mount_mgr::drive_info`).

#![cfg(target_os = "oxide-kernel")]

use alloc::{string::String, vec, vec::Vec};
use crate::nt_file_volume_abi::{attribute_information, encode, fs_type_of_magic, volume_information, FileDevice,
    FILE_FS_ATTRIBUTE_INFORMATION, FILE_FS_VOLUME_INFORMATION};
use crate::nt_mount_mgr::MOUNTMGR_FS_TYPE_NTFS;
use sched::nt_object::NtFsDevice;

const STATUS_SUCCESS: u64 = 0;
const STATUS_INVALID_PARAMETER: u64 = 0xc000_000d;
const STATUS_INVALID_HANDLE: u64 = 0xc000_0008;
const STATUS_ACCESS_VIOLATION: u64 = 0xc000_0005;
const STATUS_BUFFER_TOO_SMALL: u64 = 0xc000_0023;
const STATUS_OBJECT_TYPE_MISMATCH: u64 = 0xc000_0024;
const STATUS_ACCESS_DENIED: u64 = 0xc000_0022;
const STATUS_NOT_SUPPORTED: u64 = 0xc000_00bb;
const FILE_FS_LABEL_INFORMATION: u32 = 2;
const FILE_WRITE_ATTRIBUTES: u32 = 0x0100;
const EXT4_LABEL_BYTES: usize = 16;

/// Answer filesystem-information queries for the file behind `handle`.
/// # C: O(1), O(depth × lookup + drives × lookup) for volume and attribute
pub fn query(cur: &sched::Task, handle: u32, io_status: u64, information: u64, length: u32, class: u32) -> u64 {
    if io_status == 0 || information == 0 { return STATUS_INVALID_PARAMETER; }
    let table = cur.thread_group.nt_handles();
    let native = sched::nt_object::NtHandle::from_raw(handle);
    let object = match table.get_checked(native, None, crate::nt_file_volume_abi::VOLUME_QUERY_ACCESS) { Ok(object) => object, Err(error) => return u64::from(error.status()) };
    if object.device_file().is_some() { return crate::nt_driver_io::volume(cur, &object, io_status, information, length, class); }
    if let Some(NtFsDevice::Volume(index)) = object.fs_device() {
        let roots = crate::nt_file_name_vfs::drive_roots();
        let Some(volume) = crate::nt_mount_mgr::drive_volume(index, &roots) else {
            return finish(io_status, STATUS_INVALID_HANDLE, 0);
        };
        let drive = crate::nt_mount_mgr::drive_info(
            &volume,
            |root, name, cap| crate::nt_device_io::read_root_file(cur, root, name, cap),
        );
        let (status, payload) = match class {
            FILE_FS_VOLUME_INFORMATION => volume_information(length, || Some(drive.clone())),
            FILE_FS_ATTRIBUTE_INFORMATION => attribute_information(length, || drive.fs_type),
            _ => return u64::from(crate::nt_pipe_info::unanswered_status(class, length)),
        };
        if status != STATUS_SUCCESS { return finish(io_status, status, 0); }
        if uaccess::copy_to_user(information, &payload).is_err() { return STATUS_ACCESS_VIOLATION; }
        return finish(io_status, STATUS_SUCCESS, payload.len() as u64);
    }
    if object.pipe_endpoint().is_some() {
        let record = match crate::nt_pipe_info::volume_information(class, length) { Ok(record) => record, Err(status) => return u64::from(status) };
        if uaccess::copy_to_user(information, &record).is_err() { return STATUS_ACCESS_VIOLATION; }
        return finish(io_status, STATUS_SUCCESS, record.len() as u64);
    }
    // A mailslot end or a device opened itself has no volume to describe.
    if object.mailslot_end().is_some() || object.fs_device().is_some() { return STATUS_OBJECT_TYPE_MISMATCH; }
    if let Some(console) = object.condrv() {
        let (status, payload) = crate::nt_condrv::volume_information(console, class, length as usize);
        if status != 0 { return finish(io_status, u64::from(status), 0); }
        if uaccess::copy_to_user(information, &payload).is_err() { return STATUS_ACCESS_VIOLATION; }
        return finish(io_status, STATUS_SUCCESS, payload.len() as u64);
    }
    let Some(file) = object.file() else { return STATUS_INVALID_HANDLE; };
    let Some(mount) = file.vfsmount() else { return STATUS_INVALID_HANDLE; };
    let attrs = vfs::generic_fillattr(file.inode(), &vfs::IDENTITY);
    let file_dev = u64::from(attrs.dev.raw());
    let drive = || crate::nt_file_name_vfs::file_drive_info(&file, file_dev,
        |root, name, cap| crate::nt_device_io::read_root_file(cur, root, name, cap));
    let (status, payload) = match class {
        FILE_FS_VOLUME_INFORMATION => volume_information(length, drive),
        FILE_FS_ATTRIBUTE_INFORMATION => attribute_information(length, || match drive() {
            Some(drive) => drive.fs_type,
            None => mount.sb.statfs_at(file.inode()).map_or(MOUNTMGR_FS_TYPE_NTFS, |stat| fs_type_of_magic(stat.f_type)),
        }),
        _ => {
            let Ok(stat) = mount.sb.statfs_at(file.inode()) else { return STATUS_INVALID_PARAMETER; };
            let device = FileDevice { kind: file.inode().file_type(),
                rdev_major: vfs::Devt::from_raw(attrs.rdev).major(), dev_major: attrs.dev.major() };
            let (payload, required) = match encode(&stat, class, device) {
                Ok(value) => value,
                Err(error) => return error,
            };
            if (length as usize) < required { return finish(io_status, STATUS_BUFFER_TOO_SMALL, 0); }
            (STATUS_SUCCESS, payload)
        }
    };
    if status != STATUS_SUCCESS { return finish(io_status, status, 0); }
    if uaccess::copy_to_user(information, &payload).is_err() { return STATUS_ACCESS_VIOLATION; }
    if finish(io_status, STATUS_SUCCESS, payload.len() as u64) != STATUS_SUCCESS { return STATUS_ACCESS_VIOLATION; }
    STATUS_SUCCESS
}

/// Set the filesystem label through the filesystem backend that owns the open
/// file. The NT buffer is UTF-16; the backend validates and persists the UTF-8
/// label under its normal mount-write and capability rules. # C: O(label length)
pub fn set(cur: &sched::Task, handle: u32, io_status: u64, information: u64, length: u32, class: u32) -> u64 {
    if io_status == 0 || information == 0 { return STATUS_INVALID_PARAMETER; }
    if class != FILE_FS_LABEL_INFORMATION { return finish(io_status, STATUS_NOT_SUPPORTED, 0); }
    if length < 4 { return finish(io_status, STATUS_BUFFER_TOO_SMALL, 0); }
    let label_bytes = match uaccess::get_user_u32(information) {
        Ok(value) => value as usize,
        Err(_) => return STATUS_ACCESS_VIOLATION,
    };
    if label_bytes & 1 != 0 || label_bytes > length as usize - 4 { return finish(io_status, STATUS_INVALID_PARAMETER, 0); }
    let mut raw = vec![0u8; label_bytes];
    if label_bytes != 0 && uaccess::copy_from_user(&mut raw, information.saturating_add(4)).is_err() {
        return STATUS_ACCESS_VIOLATION;
    }
    let units: Vec<u16> = raw.chunks_exact(2).map(|pair| u16::from_le_bytes([pair[0], pair[1]])).collect();
    let Ok(label) = String::from_utf16(&units) else { return finish(io_status, STATUS_INVALID_PARAMETER, 0); };
    if label.as_bytes().len() > EXT4_LABEL_BYTES { return finish(io_status, STATUS_INVALID_PARAMETER, 0); }
    let table = cur.thread_group.nt_handles();
    let native = sched::nt_object::NtHandle::from_raw(handle);
    let object = match table.get_checked(native, None, FILE_WRITE_ATTRIBUTES) {
        Ok(object) => object,
        Err(error) => return u64::from(error.status()),
    };
    let Some(file) = object.file() else { return finish(io_status, STATUS_OBJECT_TYPE_MISMATCH, 0); };
    let Some(mount) = file.vfsmount() else { return finish(io_status, STATUS_INVALID_HANDLE, 0); };
    if vfs::mount::mnt_want_write(&mount).is_err() { return finish(io_status, STATUS_ACCESS_DENIED, 0); }
    let mut payload = [0u8; EXT4_LABEL_BYTES];
    payload[..label.as_bytes().len()].copy_from_slice(label.as_bytes());
    let idmap = vfs::mount::idmap_for(file.mnt_id());
    let cred = crate::pathresolve::current_cred();
    let result = file.unlocked_ioctl(&idmap, &cred, vfs::FileIoctlCmd::SetFsLabelPrepare(cur.has_cap(sched::cap::SYS_ADMIN)))
        .and_then(|_| file.unlocked_ioctl(&idmap, &cred, vfs::FileIoctlCmd::SetFsLabel(payload)));
    vfs::mount::mnt_drop_write(&mount);
    match result {
        Ok(_) => finish(io_status, STATUS_SUCCESS, 0),
        Err(error) => finish(io_status, crate::nt_file_policy::status_from_errno(-(error as i64)), 0),
    }
}

fn finish(io_status: u64, status: u64, information: u64) -> u64 {
    if uaccess::put_user_u64(io_status, status).is_err()
        || io_status.checked_add(8).and_then(|address| uaccess::put_user_u64(address, information).ok()).is_none() {
        STATUS_ACCESS_VIOLATION
    } else { status }
}
