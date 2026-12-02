use alloc::sync::Arc;
use syscall::errno::Errno;

use crate::ioctl_user as user;
use crate::move_extent_abi::{self, AdmitError, BYTES};
use super::uapi::EXT4_IOC_MOVE_EXT;

/// Filesystem `EXT4_IOC_MOVE_EXT`; owns fd admission and usercopy ordering.
/// # C: filesystem extent move
pub(super) fn handle(file: &vfs::File, fdt: &vfs::FdTable, req: u64, arg: u64) -> Option<i64> {
    if req != EXT4_IOC_MOVE_EXT { return None; }
    let mode = file.f_mode();
    if move_extent_abi::admit_orig(mode.contains(vfs::Fmode::READ), mode.contains(vfs::Fmode::WRITE)).is_err() {
        return Some(-(Errno::Ebadf.as_i32() as i64));
    }
    let mut bytes = match user::get_bytes::<BYTES>(arg) {
        Ok(bytes) => bytes, Err(rv) => return Some(rv),
    };
    let input = move_extent_abi::decode(&bytes);
    let donor = match i32::try_from(input.donor_fd).ok().and_then(|fd| fdt.get(fd).ok()) {
        Some(donor) => donor, None => return Some(-(Errno::Ebadf.as_i32() as i64)),
    };
    let same_sb = match (file.inode().i_sb(), donor.inode().i_sb()) {
        (Some(a), Some(b)) => Arc::ptr_eq(&a, &b),
        _ => false,
    };
    match move_extent_abi::admit_donor(donor.f_mode().contains(vfs::Fmode::WRITE), same_sb) {
        Ok(()) => {}
        Err(AdmitError::BadDonorMode) => return Some(-(Errno::Ebadf.as_i32() as i64)),
        Err(AdmitError::CrossDevice) => return Some(-(Errno::Exdev.as_i32() as i64)),
        Err(AdmitError::BadOrigMode) => unreachable!(),
    }
    let _write = match file.mount_write_guard() {
        Ok(write) => write, Err(error) => return Some(-(error as i64)),
    };
    let result = file.move_extents(&donor, vfs::MoveExtentRequest {
        orig_start: input.orig_start, donor_start: input.donor_start, len: input.len,
    });
    move_extent_abi::set_moved_len(&mut bytes, result.moved_len);
    if let Err(rv) = user::put_bytes(arg, &bytes) { return Some(rv); }
    Some(result.error.map_or(0, |error| -(error as i64)))
}
