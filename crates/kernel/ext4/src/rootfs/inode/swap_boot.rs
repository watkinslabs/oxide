use alloc::sync::Weak;
use core::sync::atomic::Ordering;

use vfs::{File, FileType, KResult, VfsError};

use super::data::{Ext4FileData, ext4_state_of, publish_size};
use crate::extent_rw::boot_swap::EXT4_BOOT_LOADER_INO;
use crate::inode::EXT4_INLINE_DATA_FL;
use crate::inode::flags::{EXT4_APPEND_FL, EXT4_ENCRYPT_FL, EXT4_IMMUTABLE_FL,
    EXT4_JOURNAL_DATA_FL};

fn publish(inode: &vfs::Inode, raw: &crate::Inode) {
    publish_size(inode, raw.size);
    inode.set_blocks(raw.i_blocks);
    let _ = inode.set_times(Some(raw.atime), Some(raw.mtime), raw.ctime);
    super::meta::set_cached_raw_flags(inode, raw.i_flags);
}

/// `EXT4_IOC_SWAP_BOOT` backend after descriptor and mount-write admission.
/// # C: O(file writeback + inode journal transaction)
pub(crate) fn swap(file: &File, idmap: &vfs::idmap::Idmap,
    cred: &vfs::Cred, cap_sys_admin: bool) -> KResult<()>
{
    let inode = file.inode();
    if inode.file_type() != FileType::Regular { return Err(VfsError::Einval); }
    let data = inode.private::<Ext4FileData>().ok_or(VfsError::Eio)?;
    let (st, ino) = ext4_state_of(inode).ok_or(VfsError::Eio)?;
    let _inode = inode.inode_lock();
    // SAFETY: the reserved inode is unreachable by pathname and this lock is
    // its sole operation owner; no spinlock or journal handle is held here.
    let _boot = unsafe { st.boot_swap.lock() };
    let raw = st.mount.read_inode(ino).map_err(|e| super::regular::fs_err(&st, e))?;
    if raw.links_count != 1 || inode.is_swapfile() || raw.i_flags & (EXT4_ENCRYPT_FL
        | EXT4_JOURNAL_DATA_FL | EXT4_INLINE_DATA_FL) != 0 {
        return Err(VfsError::Einval);
    }
    if raw.i_flags & (EXT4_APPEND_FL | EXT4_IMMUTABLE_FL) != 0
        || !vfs::inode::inode_owner_or_capable(idmap, inode, cred) || !cap_sys_admin {
        return Err(VfsError::Eperm);
    }

    let _mutation = data.begin_swap_mutation(inode).map_err(|_| VfsError::Einval)?;
    let _dio = data.exclude_dio();
    let boot_raw = st.mount.read_inode(EXT4_BOOT_LOADER_INO).ok();
    let boot_store = boot_raw.as_ref().and_then(|raw| st.frame_stores.lock()
        .get(&(EXT4_BOOT_LOADER_INO, raw.generation)).and_then(Weak::upgrade));
    let _file_mapping = data.frames.lock_clean_range(0, u64::MAX).map_err(|_| VfsError::Eio)?;
    let _boot_mapping = match boot_store.as_ref() {
        Some(store) => Some(store.lock_clean_range(0, u64::MAX).map_err(|_| VfsError::Eio)?),
        None => None,
    };

    let boot_sectors = boot_raw.as_ref().map_or(0, |raw| raw.i_blocks);
    let file_bytes = raw.i_blocks.checked_mul(512).and_then(|n| i64::try_from(n).ok())
        .ok_or(VfsError::Efbig)?;
    let boot_bytes = boot_sectors.checked_mul(512).and_then(|n| i64::try_from(n).ok())
        .ok_or(VfsError::Efbig)?;
    let charge = boot_bytes.saturating_sub(file_bytes);
    let release = file_bytes.saturating_sub(boot_bytes);
    if charge != 0 {
        st.mount.adjust_data_quota(ino, Some(&raw), charge, 0, true)
            .map_err(|e| super::regular::fs_err(&st, e))?;
    }
    let now = vfs::inode_times::current_time(inode, vfs::inode_times::realtime_now_ns());
    let result = st.mount.swap_boot_inode(ino, now);
    let (file_raw, boot_raw) = match result {
        Ok(pair) => pair,
        Err(error) => {
            if charge != 0 {
                let _ = st.mount.adjust_data_quota(ino, Some(&raw), -charge, 0, false);
            }
            return Err(super::regular::fs_err(&st, error));
        }
    };
    if release != 0 {
        let _ = st.mount.adjust_data_quota(ino, Some(&raw), -release, 0, false);
    }

    data.frames.invalidate_range(0, u64::MAX);
    if let Some(store) = boot_store.as_ref() { store.invalidate_range(0, u64::MAX); }
    publish(inode, &file_raw);
    vfs::inode::inode_inc_iversion(inode);
    if let Some(boot) = st.i_sb().and_then(|sb| sb.ilookup(crate::rootfs::ext4_wrap_ino(
        EXT4_BOOT_LOADER_INO))) {
        publish(&boot, &boot_raw);
        if let Some(data) = boot.private::<Ext4FileData>() {
            data.raw_flags.store(boot_raw.i_flags, Ordering::Release);
        }
    }
    Ok(())
}
