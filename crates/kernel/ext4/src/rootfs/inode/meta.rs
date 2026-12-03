use vfs::idmap::Idmap;
use vfs::inode::FS_PROJINHERIT_FL;
use vfs::{FileAttr, Iattr, Inode, KResult, Timespec64, VfsError};

use super::data::{Ext4FileData, ext4_state_of};
use crate::extent_rw::meta::InodeMetaUpdate;
use crate::superblock::{COMPAT_STABLE_INODES, EXT4_LABEL_MAX, INCOMPAT_CSUM_SEED,
                        RO_COMPAT_GDT_CSUM, SB_OFF_VOLUME_NAME};

// ext4 on-disk `i_flags` (@0x20) bits — IDENTICAL to the `FS_*_FL` chattr view.
use crate::inode::flags::{EXT4_ENCRYPT_FL, EXT4_IMMUTABLE_FL,
    EXT4_JOURNAL_DATA_FL, EXT4_VERITY_FL};
const EXT4_EXTENTS_FL:   u32 = 0x0008_0000;
const EXT4_INLINE_DATA_FL: u32 = 0x1000_0000;
const EXT4_DAX_FL:       u32 = vfs::inode::FS_DAX_FL;
const EXT4_PROJINHERIT_FL: u32 = FS_PROJINHERIT_FL;
/// `lsattr`-visible ext4 flags (Linux `EXT4_FL_USER_VISIBLE` subset this
/// backend can report without advertising unsupported layouts).
const FS_FL_USER_VISIBLE:    u32 = 0x0003_DFFF | EXT4_EXTENTS_FL | EXT4_PROJINHERIT_FL | EXT4_DAX_FL;
/// `chattr`-settable ext4 flags (Linux `EXT4_FL_USER_MODIFIABLE` subset).
const FS_FL_USER_MODIFIABLE: u32 = 0x0003_80FF | EXT4_EXTENTS_FL | EXT4_PROJINHERIT_FL | EXT4_DAX_FL;

/// `ext4_fileattr_get` — the `FS_IOC_GETFLAGS` backend: the inode's on-disk
/// `i_flags` masked to the user-visible set. # C: O(1) inode read
pub(crate) fn ext4_fileattr_get(inode: &Inode) -> KResult<FileAttr> {
    let (st, ino) = ext4_state_of(inode).ok_or(VfsError::Eio)?;
    let raw = st.mount.read_inode(ino).map_err(|_| VfsError::Eio)?;
    let mut flags = raw.i_flags & FS_FL_USER_VISIBLE;
    if inode.file_type() == vfs::FileType::Regular {
        flags &= !FS_PROJINHERIT_FL;
    }
    // Linux `ext4_fileattr_get` publishes the translated `fsx_xflags` view;
    // `file_getattr(2)` reads `fa_xflags` straight out of it, so the
    // backend, not the consumer, owns the translation.
    let mut fa = vfs::fileattr_fill_flags(flags);
    fa.fsx_projid = if st.mount.live_has_project() { raw.i_projid } else { 0 };
    Ok(fa)
}

/// `EXT4_IOC_GETVERSION`: return on-disk `i_generation`.
/// # C: O(1) inode read
pub(crate) fn ext4_getversion(inode: &Inode) -> KResult<u32> {
    let (st, ino) = ext4_state_of(inode).ok_or(VfsError::Eio)?;
    Ok(st.mount.read_inode(ino).map_err(|_| VfsError::Eio)?.generation)
}

/// Linux `EXT4_IOC_SETVERSION` pre-copyin admission: owner/CAP_FOWNER, then
/// metadata_csum rejection before taking the mount write hold. # C: O(1)
pub(crate) fn ext4_setversion_prepare(inode: &Inode, idmap: &Idmap, cred: &vfs::Cred) -> KResult<()> {
    let (st, _ino) = ext4_state_of(inode).ok_or(VfsError::Eio)?;
    if !vfs::inode::inode_owner_or_capable(idmap, inode, cred) { return Err(VfsError::Eperm); }
    if st.mount.sb.has_metadata_csum() { return Err(VfsError::Enotty); }
    Ok(())
}

/// `EXT4_IOC_SETVERSION`: journal `i_generation`, stamp ctime, and bump
/// in-core i_version. # C: O(1) inode write
pub(crate) fn ext4_setversion(inode: &Inode, gen: u32) -> KResult<()> {
    let (st, ino) = ext4_state_of(inode).ok_or(VfsError::Eio)?;
    let raw = vfs::inode_times::realtime_now_ns();
    let ctime = vfs::inode_times::current_time(inode, raw);
    vfs::inode::inode_inc_iversion(inode);
    st.mount.persist_inode_generation(ino, gen, ctime).map_err(|_| VfsError::Eio)?;
    inode.set_times(None, None, ctime)
}

/// `FS_IOC_GETFSLABEL`: return `s_volume_name` padded with one NUL byte.
/// # C: O(1)
pub(crate) fn ext4_getfslabel(inode: &Inode) -> KResult<[u8; EXT4_LABEL_MAX + 1]> {
    let (st, _ino) = ext4_state_of(inode).ok_or(VfsError::Eio)?;
    let mut out = [0u8; EXT4_LABEL_MAX + 1];
    let label = st.mount.read_meta_byte_range(
        st.mount.superblock_offset() + SB_OFF_VOLUME_NAME as u64,
        EXT4_LABEL_MAX,
    ).map_err(|_| VfsError::Eio)?;
    out[..EXT4_LABEL_MAX].copy_from_slice(&label);
    Ok(out)
}

/// Linux `FS_IOC_SETFSLABEL` pre-copyin admission: CAP_SYS_ADMIN first.
/// # C: O(1)
pub(crate) fn ext4_setfslabel_prepare(cap_sys_admin: bool) -> KResult<()> {
    if cap_sys_admin { Ok(()) } else { Err(VfsError::Eperm) }
}

/// `FS_IOC_SETFSLABEL`: journal the zero-padded 16-byte superblock label.
/// # C: O(SB rw)
pub(crate) fn ext4_setfslabel(inode: &Inode, label: [u8; EXT4_LABEL_MAX]) -> KResult<()> {
    let (st, _ino) = ext4_state_of(inode).ok_or(VfsError::Eio)?;
    st.mount.persist_fs_label(&label).map_err(|_| VfsError::Eio)
}

/// Read the canonical selected-superblock UUID. # C: O(1) metadata read
pub(crate) fn ext4_getfsuuid(inode: &Inode) -> KResult<[u8; 16]> {
    let (st, _ino) = ext4_state_of(inode).ok_or(VfsError::Eio)?;
    st.mount.fs_uuid().map_err(|_| VfsError::Eio)
}
/// Admit UUID mutation before usercopy: capability, then UUID-derived identity. # C: O(1)
pub(crate) fn ext4_setfsuuid_prepare(inode: &Inode, cap_sys_admin: bool) -> KResult<()> {
    if !cap_sys_admin { return Err(VfsError::Eperm); }
    let (st, _ino) = ext4_state_of(inode).ok_or(VfsError::Eio)?;
    let sb = &st.mount.sb;
    let incompat = st.mount.live_feature_incompat();
    let uuid_is_checksum_seed = incompat & INCOMPAT_CSUM_SEED == 0
        && (sb.has_metadata_csum() || st.mount.live_feature_ro_compat() & RO_COMPAT_GDT_CSUM != 0);
    if uuid_is_checksum_seed || st.mount.live_feature_compat() & COMPAT_STABLE_INODES != 0 { return Err(VfsError::Eopnotsupp); }
    Ok(())
}

/// Journal the UUID through the single all-copy owner. # C: O(SB copies rw)
pub(crate) fn ext4_setfsuuid(inode: &Inode, uuid: [u8; 16]) -> KResult<()> {
    let (st, _ino) = ext4_state_of(inode).ok_or(VfsError::Eio)?;
    st.mount.persist_fs_uuid(&uuid).map_err(|_| VfsError::Eio)
}

/// Linux ext4 `FITRIM` admission: CAP_SYS_ADMIN first, then block discard
/// capability before any usercopy.
/// # C: O(1)
pub(crate) fn ext4_fitrim_prepare(inode: &Inode, cap_sys_admin: bool) -> KResult<()> {
    if !cap_sys_admin { return Err(VfsError::Eperm); }
    let (st, _ino) = ext4_state_of(inode).ok_or(VfsError::Eio)?;
    if st.mount.behaviour().noload
        && st.mount.sb.feature_compat & crate::superblock::COMPAT_HAS_JOURNAL != 0 {
        return Err(VfsError::Erofs);
    }
    if st.mount.dev.supports_discard()
        && st.mount.dev.queue_limits().is_ok_and(|limits| limits.max_discard_sectors() != 0) {
        Ok(())
    } else { Err(VfsError::Eopnotsupp) }
}

/// `FITRIM` execution after ABI-layer usercopy. # C: O(groups + bitmap bits)
pub(crate) fn ext4_fitrim(inode: &Inode, start: u64, len: u64, minlen: u64) -> KResult<u64> {
    let (st, _ino) = ext4_state_of(inode).ok_or(VfsError::Eio)?;
    st.mount.trim_free_space(start, len, minlen)
}

/// `ext4_fileattr_set` — the `FS_IOC_SETFLAGS` backend: fold the user-modifiable
/// bits of `fa.flags` over the preserved kernel-internal flags, persist to the
/// on-disk inode (journaled), and mirror IMMUTABLE/APPEND/NOATIME/SYNC into the
/// in-core VFS `i_flags` so `may_open`/`notify_change` enforce them at once.
/// # C: O(1) + one journaled inode write
pub(crate) fn ext4_fileattr_set(inode: &Inode, fa: &FileAttr) -> KResult<()> {
    let (st, ino) = ext4_state_of(inode).ok_or(VfsError::Eio)?;
    if st.mount.sb.is_quota_inode(ino) {
        return Err(VfsError::Eperm);
    }
    if inode.file_type() == vfs::FileType::Regular && fa.flags & EXT4_PROJINHERIT_FL != 0 {
        return Err(VfsError::Eopnotsupp);
    }
    if fa.flags & EXT4_JOURNAL_DATA_FL != 0
        && !matches!(inode.file_type(), vfs::FileType::Regular | vfs::FileType::Directory) {
        return Err(VfsError::Eopnotsupp);
    }
    if fa.flags & !FS_FL_USER_VISIBLE != 0 {
        return Err(VfsError::Eopnotsupp);
    }
    let regular = inode.private::<Ext4FileData>();
    // SAFETY: attribute setters serialize mode admission before waiting for data I/O.
    // Previously submitted operations release their tokens without entering this semaphore.
    let _admission = regular.map(|d| unsafe { d.dio_admission.write() });
    let _nonregular = if regular.is_none() { Some(inode.inode_lock()) } else { None };
    let cur = st.mount.read_inode(ino).map_err(|_| VfsError::Eio)?.i_flags;
    let toggle = (cur ^ fa.flags) & EXT4_JOURNAL_DATA_FL != 0;
    let mut new = (cur & !FS_FL_USER_MODIFIABLE) | (fa.flags & FS_FL_USER_MODIFIABLE);
    let requested = (new & !EXT4_JOURNAL_DATA_FL) | (fa.flags & EXT4_JOURNAL_DATA_FL);
    ext4_ioctl_check_immutable(&st, ino, cur, fa.fsx_projid, requested)?;
    if toggle && !journal_change_capable(sched::current()) { return Err(VfsError::Eperm); }
    let mut dax_conflicts = EXT4_VERITY_FL | EXT4_ENCRYPT_FL | EXT4_JOURNAL_DATA_FL;
    if inode.file_type() != vfs::FileType::Directory { dax_conflicts |= EXT4_INLINE_DATA_FL; }
    if (requested & EXT4_DAX_FL != 0 && (cur | requested) & dax_conflicts != 0)
        || (cur & EXT4_DAX_FL != 0 && requested & dax_conflicts != 0) {
        return Err(VfsError::Eopnotsupp);
    }
    let change_mode = toggle && st.mount.has_data_journal();
    if change_mode { new = requested; }
    if (cur ^ new) & EXT4_EXTENTS_FL != 0 {
        return Err(VfsError::Eopnotsupp);
    }
    let raw_now = vfs::inode_times::realtime_now_ns();
    let ctime = vfs::inode_times::current_time(inode, raw_now);
    if change_mode && inode.i_flags() & vfs::inode::S_DAX != 0 { return Err(VfsError::Ebusy); }
    if change_mode && (st.i_sb().is_some_and(|sb| sb.sb_rdonly()) || st.mount.check_journal_writable().is_err()) {
        return Err(VfsError::Erofs);
    }
    if change_mode {
        if let Some(data) = regular { data.wait_dio(); }
    }
    // SAFETY: any previously admitted direct completions have retired. The gate keeps
    // new submissions out while we quiesce cache and mmap mutations for this inode.
    let _invalidate = match regular {
        Some(d) if change_mode => Some(d.frames.lock_clean_range(0, u64::MAX).map_err(|_| VfsError::Eio)?),
        // SAFETY: project-id transfer excludes mapping and quota changes.
        Some(d) if fa.fsx_projid != inode.projid() => Some(unsafe { d.frames.invalidate_lock.write() }),
        _ => None,
    };
    if change_mode {
        if let Some(data) = regular {
            inode.file_rmap().unmap_truncate_range(0, u64::MAX);
            data.frames.invalidate_range_checked(0, u64::MAX)?;
        }
        // File writeback may allocate; finish it before taking the publisher.
        // The journal owner never enters a mapping lock or submits dirty stores.
        let publisher = st.mount.begin_journal_commit().ok_or(VfsError::Ebusy)?;
        st.mount.persist_journal_mode(&publisher, ino, new, ctime)
            .map_err(|error| super::regular::fs_err(&st, error))?;
    } else {
        st.mount.persist_inode_flags(ino, new, ctime)
            .map_err(|error| super::regular::fs_err(&st, error))?;
    }
    // The in-memory flags word is what `stat` answers from, so it moves with
    // the on-disk one (the reference updates `EXT4_I(inode)->i_flags` here).
    set_cached_raw_flags(inode, new);
    vfs::inode::inode_inc_iversion(inode);
    inode.set_times(None, None, ctime)?;
    let dax = st.mount.inode_dax_enabled(inode.i_mode(), new);
    inode.set_i_flags(super::state_flags::merge(inode.i_flags(), new, dax));
    ext4_fileattr_setproject(&st, inode, ino, fa.fsx_projid)?;
    Ok(())
}

/// A task needs CAP_SYS_RESOURCE in the initial user namespace. A kernel
/// context without a userspace task has the initial kernel credential.
fn journal_change_capable(task: Option<&sched::Task>) -> bool {
    task.is_none_or(|t| t.security.creds.user_namespace().is_initial() && t.has_cap(sched::cap::SYS_RESOURCE))
}

fn ext4_ioctl_check_immutable(
    st: &super::super::state::RootfsState,
    ino: u32,
    cur_flags: u32,
    projid: u32,
    new_flags: u32,
) -> KResult<()> {
    if cur_flags & EXT4_IMMUTABLE_FL == 0 || new_flags & EXT4_IMMUTABLE_FL == 0 {
        return Ok(());
    }
    if (cur_flags & !EXT4_IMMUTABLE_FL) != (new_flags & !EXT4_IMMUTABLE_FL) {
        return Err(VfsError::Eperm);
    }
    if st.mount.live_has_project() {
        let raw = st.mount.read_inode(ino).map_err(|_| VfsError::Eio)?;
        if raw.i_projid != projid { return Err(VfsError::Eperm); }
    }
    Ok(())
}

fn ext4_fileattr_setproject(
    st: &super::super::state::RootfsState,
    inode: &Inode,
    ino: u32,
    projid: u32,
) -> KResult<()> {
    if !st.mount.live_has_project() {
        return if projid == 0 { Ok(()) } else { Err(VfsError::Eopnotsupp) };
    }
    if st.mount.sb.inode_size as usize <= crate::csum::EXT4_GOOD_OLD_INODE_SIZE {
        return Err(VfsError::Eopnotsupp);
    }
    // SAFETY: class activation reads the old project and its reservations together.
    let _activation = unsafe { st.mount.quota_activation.read() };
    let raw = st.mount.read_inode(ino).map_err(|_| VfsError::Eio)?;
    if raw.i_projid == projid { return Ok(()); }
    super::super::quota::transfer_project_inode(st, inode, &raw, projid)?;
    let raw_now = vfs::inode_times::realtime_now_ns();
    let ctime = vfs::inode_times::current_time(inode, raw_now);
    vfs::inode::inode_inc_iversion(inode);
    inode.set_projid(projid);
    if let Err(error) = st.mount.persist_inode_project(ino, projid, ctime) {
        super::super::quota::rollback_project_inode_transfer(st, inode, &raw, raw.i_projid)?;
        inode.set_projid(raw.i_projid);
        return Err(super::regular::fs_err(st, error));
    }
    if let Some(s) = inode.private::<super::data::Ext4StatData>() {
        s.publish_project_id(projid);
    }
    inode.set_times(None, None, ctime)
}

/// `ext4_setattr`: the `i_op->setattr` for every
/// ext4 inode. Apply the prepared `ia` to the in-core inode via the generic
/// `simple_setattr` (mode / owner / times / truncate + suid-kill fold), then
/// write the mutated metadata THROUGH to the on-disk inode (journaled), so
/// chmod / chown / utimes survive inode eviction and remount — the durability
/// D5 closes. Truncate already persisted its own size/extents inside
/// `simple_setattr`; this only stamps mode/owner/times. Mirrors the
/// `persist_inode_xattrs` writeback the xattr ops use. # C: O(1) + 1 journaled
/// inode write
pub(crate) fn ext4_setattr(inode: &Inode, idmap: &Idmap, ia: &Iattr) -> KResult<()> {
    if ia.valid & vfs::ATTR_SIZE != 0 && inode.i_flags() & vfs::inode::S_VERITY != 0 {
        return Err(VfsError::Eperm);
    }
    #[cfg(feature = "debug-fsync-latency")]
    { klog::write_raw(b"[EXT4-META] setattr ino=");
      klog::write_dec_u64(ext4_state_of(inode).map(|(_, ino)| ino as u64).unwrap_or(0));
      klog::write_raw(b" valid="); klog::write_dec_u64(ia.valid as u64); klog::write_raw(b"\n"); }
    if ia.valid & vfs::ATTR_SIZE != 0 {
        return ext4_setattr_size(inode, idmap, ia);
    }
    let _owner_guard = if ia.valid & (vfs::ATTR_UID | vfs::ATTR_GID) != 0 {
        // SAFETY: ownership changes exclude new reservations and writeback through persistence.
        inode.private::<Ext4FileData>().map(|d| unsafe { d.frames.invalidate_lock.write() })
    } else { None };
    let _activation = _owner_guard.as_ref().and_then(|_| inode.private::<Ext4FileData>()).map(|d| {
        // SAFETY: this ownership change holds the mapping lock before quota activation.
        unsafe { d.st.mount.quota_activation.read() }
    });
    let old_uid = inode.uid().unwrap_or(0);
    let old_gid = inode.gid().unwrap_or(0);
    let old_mode = inode.i_mode();
    let old_atime = inode.atime().unwrap_or(Timespec64::ZERO);
    let old_mtime = inode.mtime().unwrap_or(Timespec64::ZERO);
    let old_ctime = inode.ctime().unwrap_or(Timespec64::ZERO);
    if ia.valid & (vfs::ATTR_UID | vfs::ATTR_GID) != 0 {
        if let Some((st, ino)) = ext4_state_of(inode) { refresh_cached_usage_from_raw(inode, &st, ino)?; }
    }
    if let Err(e) = vfs::simple_setattr(inode, idmap, ia) {
        #[cfg(feature = "debug-fsync-latency")]
        { klog::write_raw(b"[EXT4-META] simple-setattr err\n"); }
        return Err(e);
    }
    if let Some((st, ino)) = ext4_state_of(inode) {
        if st.mount.persist_inode_meta(
            ino,
            inode.i_mode(),
            inode.uid().unwrap_or(0),
            inode.gid().unwrap_or(0),
            inode.atime().unwrap_or(Timespec64::ZERO),
            inode.mtime().unwrap_or(Timespec64::ZERO),
            inode.ctime().unwrap_or(Timespec64::ZERO),
        ).is_err() {
            rollback_setattr_inode(inode, old_uid, old_gid, old_mode, old_atime, old_mtime, old_ctime)?;
            return Err(VfsError::Eio);
        }
    }
    if ia.valid & vfs::ATTR_MODE != 0 {
        inode.store_posix_acl_chmod(inode.perm().unwrap_or(0))?;
    }
    Ok(())
}

fn ext4_setattr_size(inode: &Inode, idmap: &Idmap, ia: &Iattr) -> KResult<()> {
    let Some((st, ino)) = ext4_state_of(inode) else {
        vfs::simple_setattr(inode, idmap, ia)?;
        if ia.valid & vfs::ATTR_MODE != 0 {
            inode.store_posix_acl_chmod(inode.perm().unwrap_or(0))?;
        }
        return Ok(());
    };
    let _admission = inode.private::<Ext4FileData>().map(Ext4FileData::exclude_dio);
    let _invalidate = inode.private::<Ext4FileData>().map(|d| d.frames.lock_writeback_idle(0, u64::MAX));
    let old_uid = inode.uid().unwrap_or(0);
    let old_gid = inode.gid().unwrap_or(0);
    let old_mode = inode.i_mode();
    let old_atime = inode.atime().unwrap_or(Timespec64::ZERO);
    let old_mtime = inode.mtime().unwrap_or(Timespec64::ZERO);
    let old_ctime = inode.ctime().unwrap_or(Timespec64::ZERO);
    let raw_before = st.mount.read_inode(ino).map_err(|_| VfsError::Eio)?;
    if raw_before.i_flags & crate::inode::EXT4_EXTENTS_FL == 0
        && ia.size > st.bitmap_maxbytes { return Err(VfsError::Efbig); }
    inode.set_blocks(raw_before.i_blocks as u64);
    let new_uid = if ia.valid & vfs::ATTR_UID != 0 { idmap.map_in_uid(ia.uid) } else { old_uid };
    let new_gid = if ia.valid & vfs::ATTR_GID != 0 { idmap.map_in_gid(ia.gid) } else { old_gid };
    let owner_changed = new_uid != old_uid || new_gid != old_gid;
    if owner_changed {
        // SAFETY: the mapping lock serializes writes until truncate consumes the new ids.
        let _activation = unsafe { st.mount.quota_activation.read() };
        let usage = vfs::DquotUsage { space: raw_before.i_blocks.saturating_mul(512), reserved_space: inode.i_mapping().map_or(0, |m| m.reserved_bytes()), inodes: 1 };
        vfs::dquot_transfer_inode(inode, usage, vfs::DquotTransferIds {
            uid: Some(new_uid),
            gid: Some(new_gid),
            projid: None,
        })?;
        if inode.set_owner(new_uid, new_gid).is_err() {
            let _ = vfs::dquot_transfer_inode(inode, usage, vfs::DquotTransferIds {
                uid: Some(old_uid),
                gid: Some(old_gid),
                projid: None,
            });
            return Err(VfsError::Eio);
        }
        let owner_meta = size_setattr_meta(inode, ia, new_uid, new_gid, old_mode, old_atime, old_mtime, old_ctime);
        if st.mount.persist_inode_meta(
            ino,
            owner_meta.mode,
            owner_meta.uid,
            owner_meta.gid,
            owner_meta.atime,
            owner_meta.mtime,
            owner_meta.ctime,
        ).is_err() {
            rollback_setattr_inode(inode, old_uid, old_gid, old_mode, old_atime, old_mtime, old_ctime)?;
            return Err(VfsError::Eio);
        }
    }
    let meta = size_setattr_meta(inode, ia, new_uid, new_gid, old_mode, old_atime, old_mtime, old_ctime);
    // SAFETY: size changes replace extent mappings under the inode's mapping semaphore.

    let mut warnings = vfs::quota::DquotWarns::new();
    let resized = if let Some(data) = inode.private::<Ext4FileData>() {
        super::truncate::truncate_regular(inode, data, ia.size, Some(meta), &mut warnings)
    } else {
        st.mount.truncate_file_inode(ino, inode.size(), ia.size, Some(meta))
            .map(|_| ()).map_err(super::regular::vfs_error_from_mount)
    };
    let result = resized.and_then(|_| {
        let mut rest = *ia;
        rest.valid &= !(vfs::ATTR_SIZE | vfs::ATTR_UID | vfs::ATTR_GID);
        if rest.valid == 0 { return Ok(()); }
        if vfs::simple_setattr(inode, idmap, &rest).is_err() {
            rollback_setattr_inode(inode, old_uid, old_gid, old_mode, old_atime, old_mtime, old_ctime)?;
            return Err(VfsError::Eio);
        }
        if rest.valid & vfs::ATTR_MODE != 0 {
            inode.store_posix_acl_chmod(inode.perm().unwrap_or(0))?;
        }
        Ok(())
    });
    drop(_invalidate);
    warnings.flush(new_uid);
    result
}

fn size_setattr_meta(
    inode: &Inode,
    ia: &Iattr,
    uid: u32,
    gid: u32,
    old_mode: u16,
    old_atime: Timespec64,
    old_mtime: Timespec64,
    old_ctime: Timespec64,
) -> InodeMetaUpdate {
    let mut perm = inode.perm().unwrap_or(old_mode & 0o7777);
    if ia.valid & vfs::ATTR_MODE != 0 { perm = ia.mode & 0o7777; }
    if ia.valid & (vfs::ATTR_KILL_SUID | vfs::ATTR_KILL_SGID) != 0 {
        perm = vfs::apply_kill_priv(ia.valid, perm);
    }
    InodeMetaUpdate {
        mode: (old_mode & !0o7777) | (perm & 0o7777),
        uid,
        gid,
        atime: if ia.valid & vfs::ATTR_ATIME != 0 { ia.atime } else { old_atime },
        mtime: if ia.valid & vfs::ATTR_MTIME != 0 { ia.mtime } else { old_mtime },
        ctime: if ia.valid & vfs::ATTR_CTIME != 0 { ia.ctime } else { old_ctime },
    }
}

fn rollback_setattr_inode(
    inode: &Inode,
    old_uid: u32,
    old_gid: u32,
    old_mode: u16,
    old_atime: Timespec64,
    old_mtime: Timespec64,
    old_ctime: Timespec64,
) -> KResult<()> {
    if inode.uid().unwrap_or(0) != old_uid || inode.gid().unwrap_or(0) != old_gid {
        let usage = vfs::DquotUsage { space: inode.blocks().saturating_mul(512), reserved_space: inode.i_mapping().map_or(0, |m| m.reserved_bytes()), inodes: 1 };
        match vfs::dquot_transfer_inode(inode, usage, vfs::DquotTransferIds {
            uid: Some(old_uid),
            gid: Some(old_gid),
            projid: None,
        }) {
            Ok(()) => {}
            Err(_) => vfs::dquot_transfer_inode(inode, usage, vfs::DquotTransferIds {
                uid: Some(old_uid),
                gid: Some(old_gid),
                projid: None,
            })?,
        }
        inode.set_owner(old_uid, old_gid)?;
    }
    inode.set_perm(old_mode & 0o7777)?;
    inode.set_times(Some(old_atime), Some(old_mtime), old_ctime)
}

fn refresh_cached_usage_from_raw(
    inode: &Inode,
    st: &super::super::state::RootfsState,
    ino: u32,
) -> KResult<()> {
    let raw = st.mount.read_inode(ino).map_err(|_| VfsError::Eio)?;
    inode.set_blocks(raw.i_blocks as u64);
    super::data::publish_size_max(inode, raw.size);
    Ok(())
}

/// Publish a new on-disk `i_flags` value into whichever private state this
/// inode carries, so a later `stat` reports it without a device read.
/// # C: O(1)
pub(crate) fn set_cached_raw_flags(inode: &Inode, flags: u32) {
    use core::sync::atomic::Ordering;
    if let Some(f) = inode.private::<super::data::Ext4FileData>() {
        f.raw_flags.store(flags, Ordering::Release);
    } else if let Some(s) = inode.private::<super::data::Ext4StatData>() {
        s.publish_flags(flags);
    }
}

#[cfg(test)]
#[path = "tests/journal_privilege.rs"]
mod journal_privilege;
