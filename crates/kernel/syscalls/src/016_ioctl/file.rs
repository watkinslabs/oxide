use super::*;
use crate::ioctl_uapi as uapi;
use alloc::vec;

pub(super) fn handle_file_ioctl(cur: &sched::Task, file: &vfs::File, req: u64, arg: u64) -> Option<i64> {
    match req {
        uapi::EXT4_IOC_GETVERSION | uapi::FS_IOC_GETVERSION =>
            Some(ioctl_getversion(file, arg)),
        uapi::EXT4_IOC_SETVERSION | uapi::FS_IOC_SETVERSION =>
            Some(ioctl_setversion(file, arg)),
        uapi::EXT4_IOC_GROUP_EXTEND => Some(ioctl_ext4_group_extend(cur, file, arg)),
        uapi::EXT4_IOC_GROUP_ADD => Some(ioctl_ext4_group_add(cur, file, arg)),
        uapi::EXT4_IOC_RESIZE_FS => Some(ioctl_ext4_resize_fs(cur, file, arg)),
        uapi::FS_IOC_GETFSLABEL => Some(ioctl_getfslabel(file, arg)),
        uapi::FS_IOC_SETFSLABEL => Some(ioctl_setfslabel(cur, file, arg)),
        uapi::EXT4_IOC_GETFSUUID => Some(ioctl_ext4_getfsuuid(file, arg)),
        uapi::EXT4_IOC_SETFSUUID => Some(ioctl_ext4_setfsuuid(cur, file, arg)),
        uapi::EXT4_IOC_GET_TUNE_SB_PARAM => Some(ioctl_ext4_get_tune(file, arg)),
        uapi::EXT4_IOC_SET_TUNE_SB_PARAM => Some(ioctl_ext4_set_tune(cur, file, arg)),
        uapi::EXT4_IOC_SWAP_BOOT => Some(ioctl_ext4_swap_boot(cur, file)),
        uapi::EXT4_IOC_PRECACHE_EXTENTS => Some(ioctl_ext4_noarg(file,
            vfs::FileIoctlCmd::Ext4PrecacheExtents)),
        uapi::EXT4_IOC_CLEAR_ES_CACHE => Some(ioctl_ext4_noarg(file,
            vfs::FileIoctlCmd::Ext4ClearEsCache)),
        uapi::EXT4_IOC_GETSTATE => Some(ioctl_ext4_getstate(file, arg)),
        uapi::EXT4_IOC_SHUTDOWN => Some(ioctl_ext4_shutdown(cur, file, arg)),
        uapi::EXT4_IOC_CHECKPOINT => Some(ioctl_ext4_checkpoint(cur, file, arg)),
        uapi::FS_IOC_ENABLE_VERITY => Some(ioctl_enable_verity(file, arg)),
        uapi::FS_IOC_MEASURE_VERITY => Some(ioctl_measure_verity(file, arg)),
        uapi::FS_IOC_READ_VERITY_METADATA => Some(ioctl_read_verity_metadata(file, arg)),
        uapi::FITRIM => Some(ioctl_fitrim(cur, file, arg)),
        uapi::FAT_IOCTL_GET_ATTRIBUTES => Some(ioctl_fat_get_attributes(file, arg)),
        uapi::FAT_IOCTL_SET_ATTRIBUTES => Some(ioctl_fat_set_attributes(cur, file, arg)),
        uapi::VFAT_IOCTL_READDIR_BOTH => Some(ioctl_fat_readdir(file, arg, false)),
        uapi::VFAT_IOCTL_READDIR_SHORT => Some(ioctl_fat_readdir(file, arg, true)),
        _ => None,
    }
}

fn ioctl_ext4_group_extend(cur: &sched::Task, file: &vfs::File, arg: u64) -> i64 {
    let prepared = ext4_resize_prepare(cur, file, true);
    if prepared != 0 { return prepared; }
    let result = match crate::userbuf::validate_user_buf_readable(arg, uapi::EXT4_U32_BYTES, 1) {
        Err(rv) => rv,
        Ok(()) => match user::get_u32(arg) {
            Err(rv) => rv,
            Ok(blocks) => ext4_resize_dispatch(file, vfs::FileIoctlCmd::Ext4GroupExtend {
                blocks: u64::from(blocks), cap_sys_resource: true }),
        },
    };
    ext4_resize_end(file);
    result
}

fn ioctl_ext4_group_add(cur: &sched::Task, file: &vfs::File, arg: u64) -> i64 {
    let mut raw = [0u8; uapi::EXT4_NEW_GROUP_BYTES as usize];
    if uaccess::copy_from_user(&mut raw, arg).is_err() {
        return -(Errno::Efault.as_i32() as i64);
    }
    let prepared = ext4_resize_prepare(cur, file, true);
    if prepared != 0 { return prepared; }
    let result = ext4_resize_dispatch(file, vfs::FileIoctlCmd::Ext4GroupAdd {
        input: uapi::ext4_new_group_decode(&raw), cap_sys_resource: true });
    ext4_resize_end(file);
    result
}

fn ioctl_ext4_resize_fs(cur: &sched::Task, file: &vfs::File, arg: u64) -> i64 {
    let blocks = match crate::user_mem::get_u64(arg) {
        Ok(value) => value,
        Err(error) => return -(error.as_i32() as i64),
    };
    let prepared = ext4_resize_prepare(cur, file, false);
    if prepared != 0 { return prepared; }
    let result = ext4_resize_dispatch(file,
        vfs::FileIoctlCmd::Ext4ResizeFs { blocks, cap_sys_resource: true });
    ext4_resize_end(file);
    result
}

fn ext4_resize_end(file: &vfs::File) {
    let idmap = vfs::mount::idmap_for(file.mnt_id());
    let cred = crate::pathresolve::current_cred();
    let _ = file.unlocked_ioctl(&idmap, &cred, vfs::FileIoctlCmd::Ext4ResizeEnd);
}

fn ext4_resize_prepare(cur: &sched::Task, file: &vfs::File, reject_bigalloc: bool) -> i64 {
    let idmap = vfs::mount::idmap_for(file.mnt_id());
    let cred = crate::pathresolve::current_cred();
    match file.unlocked_ioctl(&idmap, &cred, vfs::FileIoctlCmd::Ext4ResizePrepare {
        cap_sys_resource: cur.has_cap(sched::cap::SYS_RESOURCE), reject_bigalloc,
    }) {
        Ok(_) => 0,
        Err(error) => -(error as i64),
    }
}

fn ext4_resize_dispatch(file: &vfs::File, cmd: vfs::FileIoctlCmd) -> i64 {
    let mount = file.vfsmount();
    if let Some(ref mnt) = mount {
        if let Err(error) = vfs::mount::mnt_want_write(mnt) { return -(error as i64); }
        if mnt.sb().is_readonly() {
            vfs::mount::mnt_drop_write(mnt);
            return -(vfs::VfsError::Erofs as i64);
        }
    }
    let idmap = vfs::mount::idmap_for(file.mnt_id());
    let cred = crate::pathresolve::current_cred();
    let result = match file.unlocked_ioctl(&idmap, &cred, cmd) {
        Ok(_) => 0,
        Err(error) => -(error as i64),
    };
    if let Some(ref mnt) = mount { vfs::mount::mnt_drop_write(mnt); }
    result
}

fn ioctl_enable_verity(file: &vfs::File, arg: u64) -> i64 {
    use fsverity::ioctl as abi;
    if let Err(rv) = crate::userbuf::validate_user_buf_readable(
        arg, u64::from(abi::VERITY_ENABLE_ARG_SIZE), 1) { return rv; }
    let fixed = match user::get_bytes::<{ abi::VERITY_ENABLE_ARG_SIZE as usize }>(arg) {
        Ok(bytes) => bytes, Err(rv) => return rv,
    };
    let head = match abi::decode_enable(&fixed) {
        Ok(head) => head, Err(error) => return -(error.as_i32() as i64),
    };
    let cred = crate::pathresolve::current_cred();
    if let Err(error) = file.inode().permission(vfs::MAY_WRITE, &cred) {
        return -(error as i64);
    }
    if !file.f_mode().contains(vfs::Fmode::READ) {
        return -(Errno::Ebadf.as_i32() as i64);
    }
    if file.inode().i_flags() & vfs::S_APPEND != 0 {
        return -(Errno::Eperm.as_i32() as i64);
    }
    match file.inode().file_type() {
        vfs::FileType::Directory => return -(Errno::Eisdir.as_i32() as i64),
        vfs::FileType::Regular => {}
        _ => return -(Errno::Einval.as_i32() as i64),
    }
    let mount = file.vfsmount();
    if let Some(ref mount) = mount {
        if let Err(error) = vfs::mount::mnt_get_write_access(mount) {
            return -(error as i64);
        }
    }
    if let Err(error) = file.inode().deny_write_access() {
        if let Some(ref mount) = mount { vfs::mount::mnt_put_write_access(mount); }
        return -(error as i64);
    }
    let idmap = vfs::mount::idmap_for(file.mnt_id());
    let result = (|| {
        let mut salt = vec![0u8; head.salt_size as usize];
        if !salt.is_empty() {
            crate::userbuf::validate_user_buf_readable(
                head.salt_ptr, salt.len() as u64, 1).map_err(|error| -error)?;
            user::get_into(head.salt_ptr, &mut salt).map_err(|error| -error)?;
        }
        let mut signature = vec![0u8; head.sig_size as usize];
        if !signature.is_empty() {
            crate::userbuf::validate_user_buf_readable(
                head.sig_ptr, signature.len() as u64, 1).map_err(|error| -error)?;
            user::get_into(head.sig_ptr, &mut signature).map_err(|error| -error)?;
        }
        file.unlocked_ioctl(&idmap, &cred,
            vfs::FileIoctlCmd::EnableVerity(vfs::VerityEnableArg {
                hash_algorithm: head.hash_algorithm, block_size: head.block_size,
                salt, signature,
            })).map_err(|error| error as i64)
    })();
    file.inode().allow_write_access();
    if let Some(ref mount) = mount { vfs::mount::mnt_put_write_access(mount); }
    match result { Ok(_) => 0, Err(error) => -error }
}

fn ioctl_measure_verity(file: &vfs::File, arg: u64) -> i64 {
    use fsverity::ioctl as abi;
    let idmap = vfs::mount::idmap_for(file.mnt_id());
    let cred = crate::pathresolve::current_cred();
    let (algorithm, digest) = match file.unlocked_ioctl(
        &idmap, &cred, vfs::FileIoctlCmd::MeasureVerity) {
        Ok(vfs::FileIoctlReply::VerityDigest { algorithm, digest }) => (algorithm, digest),
        Ok(_) => return -(Errno::Enotty.as_i32() as i64),
        Err(error) => return -(error as i64),
    };
    let size_ptr = match arg.checked_add(abi::VD_SIZE as u64) {
        Some(pointer) => pointer, None => return -(Errno::Efault.as_i32() as i64),
    };
    if let Err(rv) = crate::userbuf::validate_user_buf_readable(size_ptr, 2, 1) { return rv; }
    let capacity = match user::get_u16(size_ptr) {
        Ok(value) => value as usize, Err(rv) => return rv,
    };
    if capacity < digest.len() { return -(Errno::Eoverflow.as_i32() as i64); }
    let total = abi::VD_DIGEST as u64 + digest.len() as u64;
    if let Err(rv) = crate::userbuf::validate_user_buf_writable(arg, total, 1) { return rv; }
    let mut head = [0u8; abi::VERITY_DIGEST_HEAD_SIZE as usize];
    head[abi::VD_ALGORITHM..abi::VD_ALGORITHM + 2].copy_from_slice(&algorithm.to_le_bytes());
    head[abi::VD_SIZE..abi::VD_SIZE + 2].copy_from_slice(&(digest.len() as u16).to_le_bytes());
    if let Err(rv) = user::put_bytes(arg, &head) { return rv; }
    match user::put_bytes(arg + abi::VD_DIGEST as u64, &digest) { Ok(()) => 0, Err(rv) => rv }
}

fn ioctl_read_verity_metadata(file: &vfs::File, arg: u64) -> i64 {
    use fsverity::ioctl as abi;
    // Linux first requires a live verity info owner, then copies the request.
    let idmap = vfs::mount::idmap_for(file.mnt_id());
    let cred = crate::pathresolve::current_cred();
    if let Err(error) = file.unlocked_ioctl(&idmap, &cred, vfs::FileIoctlCmd::MeasureVerity) {
        return -(error as i64);
    }
    if let Err(rv) = crate::userbuf::validate_user_buf_readable(
        arg, u64::from(abi::VERITY_READ_METADATA_SIZE), 1) { return rv; }
    let fixed = match user::get_bytes::<{ abi::VERITY_READ_METADATA_SIZE as usize }>(arg) {
        Ok(bytes) => bytes, Err(rv) => return rv,
    };
    let request = match abi::decode_read_metadata(&fixed) {
        Ok(request) => request, Err(error) => return -(error.as_i32() as i64),
    };
    let bytes = match file.unlocked_ioctl(&idmap, &cred,
        vfs::FileIoctlCmd::ReadVerityMetadata {
            kind: request.kind, offset: request.offset, length: request.length,
        }) {
        Ok(vfs::FileIoctlReply::VerityMetadata(bytes)) => bytes,
        Ok(_) => return -(Errno::Enotty.as_i32() as i64),
        Err(error) => return -(error as i64),
    };
    if let Err(rv) = crate::userbuf::validate_user_buf_writable(
        request.buf_ptr, bytes.len() as u64, 1) { return rv; }
    match user::put_bytes(request.buf_ptr, &bytes) {
        Ok(()) => bytes.len() as i64, Err(rv) => rv,
    }
}

fn ioctl_ext4_noarg(file: &vfs::File, cmd: vfs::FileIoctlCmd) -> i64 {
    let idmap = vfs::mount::idmap_for(file.mnt_id());
    let cred = crate::pathresolve::current_cred();
    match file.unlocked_ioctl(&idmap, &cred, cmd) {
        Ok(_) => 0, Err(e) => -(e as i64),
    }
}

fn ioctl_ext4_getstate(file: &vfs::File, arg: u64) -> i64 {
    let idmap = vfs::mount::idmap_for(file.mnt_id());
    let cred = crate::pathresolve::current_cred();
    let state = match file.unlocked_ioctl(&idmap, &cred, vfs::FileIoctlCmd::Ext4GetState) {
        Ok(vfs::FileIoctlReply::U32(v)) => v,
        Ok(_) => return -(Errno::Enotty.as_i32() as i64), Err(e) => return -(e as i64),
    };
    if let Err(rv) = crate::userbuf::validate_user_buf_writable(arg, uapi::EXT4_U32_BYTES, 1) { return rv; }
    match user::put_u32(arg, state) { Ok(()) => 0, Err(rv) => rv }
}

fn ioctl_ext4_shutdown(cur: &sched::Task, file: &vfs::File, arg: u64) -> i64 {
    if !cur.has_cap(sched::cap::SYS_ADMIN) { return -(Errno::Eperm.as_i32() as i64); }
    if let Err(rv) = crate::userbuf::validate_user_buf_readable(arg, uapi::EXT4_U32_BYTES, 1) { return rv; }
    let mode = match user::get_u32(arg) { Ok(v) => v, Err(rv) => return rv };
    let idmap = vfs::mount::idmap_for(file.mnt_id());
    let cred = crate::pathresolve::current_cred();
    match file.unlocked_ioctl(&idmap, &cred,
        vfs::FileIoctlCmd::Ext4Shutdown { mode, cap_sys_admin: true }) {
        Ok(_) => 0, Err(e) => -(e as i64),
    }
}

fn ioctl_ext4_checkpoint(cur: &sched::Task, file: &vfs::File, arg: u64) -> i64 {
    if let Err(rv) = crate::userbuf::validate_user_buf_readable(arg, uapi::EXT4_U32_BYTES, 1) { return rv; }
    let flags = match user::get_u32(arg) { Ok(v) => v, Err(rv) => return rv };
    let idmap = vfs::mount::idmap_for(file.mnt_id());
    let cred = crate::pathresolve::current_cred();
    match file.unlocked_ioctl(&idmap, &cred, vfs::FileIoctlCmd::Ext4Checkpoint {
        flags, cap_sys_admin: cur.has_cap(sched::cap::SYS_ADMIN),
    }) {
        Ok(_) => 0, Err(e) => -(e as i64),
    }
}

fn ioctl_ext4_swap_boot(cur: &sched::Task, file: &vfs::File) -> i64 {
    if !file.f_mode().contains(vfs::Fmode::WRITE) {
        return -(Errno::Ebadf.as_i32() as i64);
    }
    let m = file.vfsmount();
    if let Some(ref mnt) = m {
        if let Err(e) = vfs::mount::mnt_want_write(mnt) { return -(e as i64); }
        if mnt.sb().is_readonly() {
            vfs::mount::mnt_drop_write(mnt); return -(vfs::VfsError::Erofs as i64);
        }
    }
    let idmap = vfs::mount::idmap_for(file.mnt_id());
    let cred = crate::pathresolve::current_cred();
    let rv = match file.unlocked_ioctl(&idmap, &cred,
        vfs::FileIoctlCmd::SwapExt4Boot(cur.has_cap(sched::cap::SYS_ADMIN))) {
        Ok(_) => 0, Err(e) => -(e as i64),
    };
    if let Some(ref mnt) = m { vfs::mount::mnt_drop_write(mnt); }
    rv
}

fn ioctl_ext4_get_tune(file: &vfs::File, arg: u64) -> i64 {
    let idmap = vfs::mount::idmap_for(file.mnt_id());
    let cred = crate::pathresolve::current_cred();
    let params = match file.unlocked_ioctl(&idmap, &cred, vfs::FileIoctlCmd::GetExt4Tune) {
        Ok(vfs::FileIoctlReply::Ext4Tune(v)) => v,
        Ok(_) => return -(Errno::Enotty.as_i32() as i64), Err(e) => return -(e as i64),
    };
    if let Err(rv) = crate::userbuf::validate_user_buf_writable(arg, uapi::EXT4_TUNE_BYTES, 1) { return rv; }
    match user::put_bytes(arg, &uapi::ext4_tune_encode(&params)) { Ok(()) => 0, Err(rv) => rv }
}

fn ioctl_ext4_set_tune(cur: &sched::Task, file: &vfs::File, arg: u64) -> i64 {
    let idmap = vfs::mount::idmap_for(file.mnt_id());
    let cred = crate::pathresolve::current_cred();
    if let Err(e) = file.unlocked_ioctl(&idmap, &cred,
        vfs::FileIoctlCmd::SetExt4TunePrepare(cur.has_cap(sched::cap::SYS_ADMIN))) {
        return -(e as i64);
    }
    if let Err(rv) = crate::userbuf::validate_user_buf_readable(arg, uapi::EXT4_TUNE_BYTES, 1) { return rv; }
    let raw = match user::get_bytes::<{ uapi::EXT4_TUNE_BYTES as usize }>(arg) {
        Ok(v) => v, Err(rv) => return rv,
    };
    let params = match file.unlocked_ioctl(&idmap, &cred,
        vfs::FileIoctlCmd::ValidateExt4Tune(uapi::ext4_tune_decode(&raw))) {
        Ok(vfs::FileIoctlReply::Ext4Tune(v)) => v,
        Ok(_) => return -(Errno::Enotty.as_i32() as i64), Err(e) => return -(e as i64),
    };
    let m = file.vfsmount();
    if let Some(ref mnt) = m {
        if let Err(e) = vfs::mount::mnt_want_write(mnt) { return -(e as i64); }
        if mnt.sb().is_readonly() {
            vfs::mount::mnt_drop_write(mnt); return -(vfs::VfsError::Erofs as i64);
        }
    }
    let rv = match file.unlocked_ioctl(&idmap, &cred, vfs::FileIoctlCmd::SetExt4Tune(params)) {
        Ok(_) => 0, Err(e) => -(e as i64),
    };
    if let Some(ref mnt) = m { vfs::mount::mnt_drop_write(mnt); }
    rv
}

fn ioctl_ext4_getfsuuid(file: &vfs::File, arg: u64) -> i64 {
    if let Err(rv) = crate::userbuf::validate_user_buf_readable(
        arg, uapi::EXT4_FSUUID_HEADER_BYTES, 1) { return rv; }
    let header = match user::get_bytes::<8>(arg) { Ok(v) => v, Err(rv) => return rv };
    let (len, flags) = uapi::ext4_fsuuid_header(header);
    if len == 0 {
        if let Err(rv) = crate::userbuf::validate_user_buf_writable(arg, 4, 1) { return rv; }
        return match user::put_u32(arg, uapi::EXT4_FSUUID_BYTES as u32) { Ok(()) => 0, Err(rv) => rv };
    }
    if !uapi::ext4_fsuuid_get_valid(len, flags) {
        return -(Errno::Einval.as_i32() as i64);
    }
    let idmap = vfs::mount::idmap_for(file.mnt_id());
    let cred = crate::pathresolve::current_cred();
    let uuid = match file.unlocked_ioctl(&idmap, &cred, vfs::FileIoctlCmd::GetExt4FsUuid) {
        Ok(vfs::FileIoctlReply::Uuid(v)) => v,
        Ok(_) => return -(Errno::Enotty.as_i32() as i64),
        Err(e) => return -(e as i64),
    };
    if let Err(rv) = crate::userbuf::validate_user_buf_writable(
        arg, uapi::EXT4_FSUUID_HEADER_BYTES, 1) { return rv; }
    let mut header = [0u8; 8];
    header[..4].copy_from_slice(&(uapi::EXT4_FSUUID_BYTES as u32).to_ne_bytes());
    if let Err(rv) = user::put_bytes(arg, &header) { return rv; }
    let uuid_arg = match arg.checked_add(uapi::EXT4_FSUUID_HEADER_BYTES) {
        Some(v) => v, None => return -(Errno::Efault.as_i32() as i64),
    };
    if let Err(rv) = crate::userbuf::validate_user_buf_writable(
        uuid_arg, uapi::EXT4_FSUUID_BYTES as u64, 1) { return rv; }
    match user::put_bytes(uuid_arg, &uuid) { Ok(()) => 0, Err(rv) => rv }
}

fn ioctl_ext4_setfsuuid(cur: &sched::Task, file: &vfs::File, arg: u64) -> i64 {
    let idmap = vfs::mount::idmap_for(file.mnt_id());
    let cred = crate::pathresolve::current_cred();
    let cap = cur.has_cap(sched::cap::SYS_ADMIN);
    if let Err(e) = file.unlocked_ioctl(
        &idmap, &cred, vfs::FileIoctlCmd::SetExt4FsUuidPrepare(cap)) { return -(e as i64); }
    if let Err(rv) = crate::userbuf::validate_user_buf_readable(
        arg, uapi::EXT4_FSUUID_HEADER_BYTES, 1) { return rv; }
    let header = match user::get_bytes::<8>(arg) { Ok(v) => v, Err(rv) => return rv };
    let (len, flags) = uapi::ext4_fsuuid_header(header);
    if !uapi::ext4_fsuuid_set_valid(len, flags) {
        return -(Errno::Einval.as_i32() as i64);
    }
    let uuid_arg = match arg.checked_add(uapi::EXT4_FSUUID_HEADER_BYTES) {
        Some(v) => v, None => return -(Errno::Efault.as_i32() as i64),
    };
    if let Err(rv) = crate::userbuf::validate_user_buf_readable(
        uuid_arg, uapi::EXT4_FSUUID_BYTES as u64, 1) { return rv; }
    let mut uuid = [0u8; uapi::EXT4_FSUUID_BYTES];
    if let Err(rv) = user::get_into(uuid_arg, &mut uuid) { return rv; }
    let m = file.vfsmount();
    if let Some(ref mnt) = m {
        if let Err(e) = vfs::mount::mnt_want_write(mnt) { return -(e as i64); }
        if mnt.sb().is_readonly() {
            vfs::mount::mnt_drop_write(mnt);
            return -(vfs::VfsError::Erofs as i64);
        }
    }
    let rv = match file.unlocked_ioctl(&idmap, &cred, vfs::FileIoctlCmd::SetExt4FsUuid(uuid)) {
        Ok(_) => 0, Err(e) => -(e as i64),
    };
    if let Some(ref mnt) = m { vfs::mount::mnt_drop_write(mnt); }
    rv
}

fn ioctl_fat_get_attributes(file: &vfs::File, arg: u64) -> i64 {
    let idmap = vfs::mount::idmap_for(file.mnt_id());
    let cred = crate::pathresolve::current_cred();
    let attr = match file.unlocked_ioctl(&idmap, &cred, vfs::FileIoctlCmd::FatGetAttributes) {
        Ok(vfs::FileIoctlReply::U32(v)) => v,
        Ok(_) => return -(Errno::Enotty.as_i32() as i64),
        Err(e) => return -(e as i64),
    };
    if let Err(rv) = crate::userbuf::validate_user_buf_writable(arg, uapi::INT_BYTES, 1) { return rv; }
    match user::put_u32(arg, attr) { Ok(()) => 0, Err(rv) => rv }
}

fn ioctl_fat_set_attributes(cur: &sched::Task, file: &vfs::File, arg: u64) -> i64 {
    let idmap = vfs::mount::idmap_for(file.mnt_id());
    let cred = crate::pathresolve::current_cred();
    if let Err(rv) = crate::userbuf::validate_user_buf_readable(arg, uapi::INT_BYTES, 1) { return rv; }
    let attr = match user::get_u32(arg) { Ok(v) => v, Err(rv) => return rv };
    match file.unlocked_ioctl(&idmap, &cred, vfs::FileIoctlCmd::FatSetAttributes {
        attr, cap_linux_immutable: cur.has_cap(sched::cap::LINUX_IMMUTABLE),
    }) { Ok(_) => 0, Err(e) => -(e as i64) }
}

fn ioctl_fat_readdir(file: &vfs::File, arg: u64, short_only: bool) -> i64 {
    let idmap = vfs::mount::idmap_for(file.mnt_id());
    let cred = crate::pathresolve::current_cred();
    if let Err(rv) = crate::userbuf::validate_user_buf_writable(arg, 560, 1) { return rv; }
    let (bytes, len) = match file.unlocked_ioctl(&idmap, &cred,
        vfs::FileIoctlCmd::FatReadDir { short_only }) {
        Ok(vfs::FileIoctlReply::Bytes(bytes, len)) => (bytes, len),
        Ok(_) => return -(Errno::Enotty.as_i32() as i64),
        Err(e) => return -(e as i64),
    };
    match user::put_bytes(arg, &bytes[..len]) { Ok(()) => 0, Err(rv) => rv }
}

fn ioctl_getversion(file: &vfs::File, arg: u64) -> i64 {
    let idmap = vfs::mount::idmap_for(file.mnt_id());
    let cred = crate::pathresolve::current_cred();
    let gen = match file.unlocked_ioctl(&idmap, &cred, vfs::FileIoctlCmd::GetVersion) {
        Ok(vfs::FileIoctlReply::U32(v)) => v,
        Ok(_) => return -(Errno::Enotty.as_i32() as i64),
        Err(e) => return -(e as i64),
    };
    if let Err(rv) = crate::userbuf::validate_user_buf_writable(arg, uapi::INT_BYTES, 1) { return rv; }
    match user::put_u32(arg, gen) { Ok(()) => 0, Err(rv) => rv }
}

fn ioctl_setversion(file: &vfs::File, arg: u64) -> i64 {
    let idmap = vfs::mount::idmap_for(file.mnt_id());
    let cred = crate::pathresolve::current_cred();
    if let Err(e) = file.unlocked_ioctl(&idmap, &cred, vfs::FileIoctlCmd::SetVersionPrepare) { return -(e as i64); }
    let m = file.vfsmount();
    if let Some(ref mnt) = m {
        if let Err(e) = vfs::mount::mnt_want_write(mnt) { return -(e as i64); }
        if mnt.sb().is_readonly() { vfs::mount::mnt_drop_write(mnt); return -(vfs::VfsError::Erofs as i64); }
    }
    if let Err(rv) = crate::userbuf::validate_user_buf_readable(arg, uapi::INT_BYTES, 1) {
        if let Some(ref mnt) = m { vfs::mount::mnt_drop_write(mnt); } return rv;
    }
    let gen = match user::get_u32(arg) {
        Ok(v) => v,
        Err(rv) => { if let Some(ref mnt) = m { vfs::mount::mnt_drop_write(mnt); } return rv; }
    };
    let rv = match file.unlocked_ioctl(&idmap, &cred, vfs::FileIoctlCmd::SetVersion(gen)) {
        Ok(_) => 0, Err(e) => -(e as i64),
    };
    if let Some(ref mnt) = m { vfs::mount::mnt_drop_write(mnt); }
    rv
}

fn ioctl_getfslabel(file: &vfs::File, arg: u64) -> i64 {
    let idmap = vfs::mount::idmap_for(file.mnt_id());
    let cred = crate::pathresolve::current_cred();
    let label = match file.unlocked_ioctl(&idmap, &cred, vfs::FileIoctlCmd::GetFsLabel) {
        Ok(vfs::FileIoctlReply::Label(v)) => v,
        Ok(_) => return -(Errno::Enotty.as_i32() as i64), Err(e) => return -(e as i64),
    };
    if let Err(rv) = crate::userbuf::validate_user_buf_writable(arg, uapi::EXT4_LABEL_BYTES, 1) { return rv; }
    match user::put_bytes(arg, &label) { Ok(()) => 0, Err(rv) => rv }
}

fn ioctl_setfslabel(cur: &sched::Task, file: &vfs::File, arg: u64) -> i64 {
    let idmap = vfs::mount::idmap_for(file.mnt_id());
    let cred = crate::pathresolve::current_cred();
    let cap = cur.has_cap(sched::cap::SYS_ADMIN);
    if let Err(e) = file.unlocked_ioctl(&idmap, &cred, vfs::FileIoctlCmd::SetFsLabelPrepare(cap)) { return -(e as i64); }
    if let Err(rv) = crate::userbuf::validate_user_buf_readable(arg, uapi::EXT4_LABEL_BYTES, 1) { return rv; }
    let mut buf = [0u8; uapi::EXT4_LABEL_MAX + 1];
    if let Err(rv) = user::get_into(arg, &mut buf) { return rv; }
    let len = match buf.iter().position(|&b| b == 0) { Some(n) => n, None => return -(Errno::Einval.as_i32() as i64) };
    let mut label = [0u8; uapi::EXT4_LABEL_MAX]; label[..len].copy_from_slice(&buf[..len]);
    let m = file.vfsmount();
    if let Some(ref mnt) = m {
        if let Err(e) = vfs::mount::mnt_want_write(mnt) { return -(e as i64); }
        if mnt.sb().is_readonly() { vfs::mount::mnt_drop_write(mnt); return -(vfs::VfsError::Erofs as i64); }
    }
    let rv = match file.unlocked_ioctl(&idmap, &cred, vfs::FileIoctlCmd::SetFsLabel(label)) { Ok(_) => 0, Err(e) => -(e as i64) };
    if let Some(ref mnt) = m { vfs::mount::mnt_drop_write(mnt); }
    rv
}

fn ioctl_fitrim(cur: &sched::Task, file: &vfs::File, arg: u64) -> i64 {
    let idmap = vfs::mount::idmap_for(file.mnt_id());
    let cred = crate::pathresolve::current_cred();
    let cap = cur.has_cap(sched::cap::SYS_ADMIN);
    if let Err(e) = file.unlocked_ioctl(&idmap, &cred, vfs::FileIoctlCmd::FitTrimPrepare(cap)) { return -(e as i64); }
    if let Err(rv) = crate::userbuf::validate_user_buf_readable(arg, uapi::FSTRIM_RANGE_BYTES, 1) { return rv; }
    if let Err(rv) = crate::userbuf::validate_user_buf_writable(arg, uapi::FSTRIM_RANGE_BYTES, 1) { return rv; }
    let range = match user::get_bytes::<{ uapi::FSTRIM_RANGE_BYTES as usize }>(arg) { Ok(b) => b, Err(rv) => return rv };
    let fld = |o: usize| { let mut v = [0u8; 8]; v.copy_from_slice(&range[o..o + 8]); u64::from_ne_bytes(v) };
    let (start, len, minlen) = (fld(0), fld(8), fld(16));
    let trimmed = match file.unlocked_ioctl(&idmap, &cred, vfs::FileIoctlCmd::FitTrim { start, len, minlen }) {
        Ok(vfs::FileIoctlReply::FitTrim(trimmed)) => trimmed,
        Ok(_) => return -(Errno::Eio.as_i32() as i64),
        Err(e) => return -(e as i64),
    };
    let mut out = [0u8; uapi::FSTRIM_RANGE_BYTES as usize];
    out[..8].copy_from_slice(&start.to_ne_bytes()); out[8..16].copy_from_slice(&trimmed.to_ne_bytes()); out[16..24].copy_from_slice(&minlen.to_ne_bytes());
    if let Err(fault) = user::put_bytes(arg, &out) { return fault; }
    0
}
