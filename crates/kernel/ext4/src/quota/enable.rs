use alloc::sync::Arc;
use alloc::vec::Vec;

use crate::rootfs::RootfsState;

use crate::inode::Inode;

use super::backend::{
    Ext4QuotaOps, detect_format, ops_as_ext4, quota_ino, read_file_info, read_info,
    read_quota_inode,
};
use super::cleanup::mark_visible_quota_file;

/// Enable ext4 quota from a hidden inode or a Linux quotactl path. # C: O(quota-file)
pub fn quota_on_ext4(st: &Arc<RootfsState>, sb: &vfs::SuperBlock, kind: vfs::QuotaType, fmt: u32, path: Option<&vfs::VfsPath>) -> vfs::KResult<()> {
    let ino = match path {
        Some(p) => quota_path_ino(sb, p)?,
        None => quota_ino(&st.mount, kind)?,
    };
    let visible = path.map(|p| p.inode().as_ref());
    quota_on_inode(st, sb, kind, fmt, ino, path.is_none(), false, visible)
}

/// Enable a journalled (visible) quota file named by the mount options.
///
/// Same visible-file handling as the quotactl path — the quota file gains the
/// immutable/noatime protection flags — but the file is reached by inode
/// number resolved in the filesystem root rather than by a namespace path,
/// because at mount time the filesystem is not yet attached anywhere.
/// # C: O(quota-file)
pub fn quota_on_journalled(st: &Arc<RootfsState>, sb: &vfs::SuperBlock, kind: vfs::QuotaType, fmt: u32, ino: u32, allow_readonly: bool) -> vfs::KResult<()> {
    let inode = st.wrap_any_ino(ino).ok_or(vfs::VfsError::Eio)?;
    quota_on_inode(st, sb, kind, fmt, ino, false, allow_readonly, Some(&inode))
}

/// Enable ext4 hidden quota inode for one quota class. # C: O(quota-file)
pub fn quota_on_hidden(st: &Arc<RootfsState>, sb: &vfs::SuperBlock, kind: vfs::QuotaType, fmt: u32) -> vfs::KResult<()> {
    quota_on_ext4(st, sb, kind, fmt, None)
}

/// Enable a hidden quota inode during RO→RW remount before `SB_RDONLY` is
/// cleared on the live superblock. # C: O(quota-file)
pub fn quota_on_hidden_remount(st: &Arc<RootfsState>, sb: &vfs::SuperBlock, kind: vfs::QuotaType, fmt: u32) -> vfs::KResult<()> {
    let ino = quota_ino(&st.mount, kind)?;
    quota_on_inode(st, sb, kind, fmt, ino, true, true, None)
}

fn quota_path_ino(sb: &vfs::SuperBlock, path: &vfs::VfsPath) -> vfs::KResult<u32> {
    let psb = path.inode().i_sb().ok_or(vfs::VfsError::Enodev)?;
    if psb.s_dev != sb.s_dev { return Err(vfs::VfsError::Exdev); }
    quota_inode_preflight(sb, path.inode(), None)?;
    Ok(path.inode().ino() as u32)
}

fn quota_on_inode(st: &Arc<RootfsState>, sb: &vfs::SuperBlock, kind: vfs::QuotaType, fmt: u32, ino: u32, hidden: bool, allow_readonly: bool, visible: Option<&vfs::Inode>) -> vfs::KResult<()> {
    let inode = read_quota_inode(&st.mount, ino)?;
    quota_raw_inode_preflight(sb, &inode, kind, allow_readonly)?;
    let fmt = if hidden && fmt == 0 { detect_format(&st.mount, &inode, kind)? } else { fmt };
    if fmt != vfs::QFMT_VFS_V0 && fmt != vfs::QFMT_VFS_V1 { return Err(vfs::VfsError::Einval); }
    read_info(&st.mount, &inode, kind, fmt)?;
    let mut info = read_file_info(&st.mount, &inode)?;
    if hidden { info.dqi_flags |= vfs::DQF_SYS_FILE; }
    let ops = match sb.s_dquot.any_operations() {
        Some(existing) => existing,
        None => Arc::new(Ext4QuotaOps::new(st.clone())),
    };
    let ext4 = ops_as_ext4(ops.as_ref()).ok_or(vfs::VfsError::Einval)?;
    // SAFETY: quota activation owns no mapping or page lock. Existing dirty
    // blocks cannot be added, converted, transferred or discarded while this
    // class is seeded from the quota file and the live mappings.
    let _activation = unsafe { st.mount.quota_activation.write() };
    vfs::quota::quota_on_prepared(sb, kind, fmt, ops.clone(), info, |activation| {
    // Previous suspended dquots were retired before this callback. Their
    // advisory offsets cannot identify freshly allocated cache objects.
    ext4.forget_file(kind);
    ext4.set_file(kind, ino, fmt, hidden);
    let stores: Vec<_> = st.frame_stores.lock().iter().filter_map(|(&(number,_), store)|
        store.upgrade().map(|store| (number,store))).collect();
        for (number, store) in stores {
            let reserved = store.delayed.reserved_bytes(&st.mount);
            if reserved == 0 || number == ino { continue; }
            let raw = st.mount.read_inode(number).map_err(|_| vfs::VfsError::Eio)?;
            let id = match kind {
                vfs::QuotaType::User => raw.uid,
                vfs::QuotaType::Group => raw.gid,
                vfs::QuotaType::Project => raw.i_projid,
            };
            let dq = activation.acquire(id)?;
            let result = dq.charge_unchecked(vfs::DquotUsage { space: 0, reserved_space: reserved, inodes: 0 });
            sb.s_dquot.dqput(dq);
            result?;
        }
    if let Some(inode) = visible {
        mark_visible_quota_file(st, inode, ino,
            |flags| ext4.remember_visible_orig_flags(kind, flags))?;
    }
    Ok(())
    })
}

fn quota_inode_preflight(sb: &vfs::SuperBlock, inode: &vfs::Inode, kind: Option<vfs::QuotaType>) -> vfs::KResult<()> {
    if inode.is_freeing() { return Err(vfs::VfsError::Euclean); }
    if inode.file_type() != vfs::FileType::Regular { return Err(vfs::VfsError::Eacces); }
    if sb.sb_rdonly() { return Err(vfs::VfsError::Erofs); }
    if kind.is_some_and(|k| sb.s_dquot.is_enabled(k)) { return Err(vfs::VfsError::Ebusy); }
    if inode.i_flags() & vfs::inode::S_ENCRYPTED != 0 { return Err(vfs::VfsError::Einval); }
    Ok(())
}

fn quota_raw_inode_preflight(sb: &vfs::SuperBlock, inode: &Inode, kind: vfs::QuotaType, allow_readonly: bool) -> vfs::KResult<()> {
    if !inode.is_reg() { return Err(vfs::VfsError::Eacces); }
    if sb.sb_rdonly() && !allow_readonly { return Err(vfs::VfsError::Erofs); }
    if sb.s_dquot.is_enabled(kind) { return Err(vfs::VfsError::Ebusy); }
    if inode.i_flags & vfs::inode::S_ENCRYPTED != 0 { return Err(vfs::VfsError::Einval); }
    Ok(())
}
