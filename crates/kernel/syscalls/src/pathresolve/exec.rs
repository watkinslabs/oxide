#![cfg(target_os = "oxide-kernel")]

use super::lookup::resolve_path_raw;

/// Linux's `do_open_execat` — resolve the pathname, apply the
/// `may_open(..., MAY_EXEC, 0)` gate, then read the image.
///
/// The resolved [`vfs::VfsPath`] comes back with the blob because the exec
/// credential transition must be computed from the SAME inode and mount this
/// check ran against: `bprm_fill_uid` re-reads the mode and re-runs
/// `inode_permission(MAY_EXEC)` on `file_inode(bprm->file)`, and `mnt_may_suid`
/// reads `file->f_path.mnt`. Re-resolving the path afterwards would open a
/// window in which the checked file and the credited file differ.
///
/// Errors come back already negated for the caller to forward:
///   * `ENOENT` / `ENOTDIR` / `ELOOP` — from the lookup itself
///   * `EACCES` — not a regular file, no execute permission, or a `noexec` mount
///   * `ENOMEM` / `EIO` — the image could not be held or read ([`read_exec_inode`])
/// # C: O(components) + O(size/PAGE)
pub fn open_exec(path: &[u8]) -> Result<(alloc::vec::Vec<u8>, vfs::VfsPath), i64> {
    let vp = open_exec_path(path)?;
    let blob = read_exec_inode(vp.inode()).map_err(|e| -(e.as_i32() as i64))?;
    Ok((blob, vp))
}

/// Resolve and permission-check an executable without reading its whole file.
/// ELF loaders use the returned path to construct the canonical file backing
/// and retain only the header prefix needed before demand paging begins.
/// # C: O(components) + O(ngroups)
pub fn open_exec_path(path: &[u8]) -> Result<vfs::VfsPath, i64> {
    let s = vfs::path_from_bytes(path);
    let vp = resolve_path_raw(&s, false).map_err(crate::namei_common::errno_from_vfs)?;
    exec_permission(&vp)?;
    Ok(vp)
}

/// `do_open_execat` under `cred` rather than the caller's: a binfmt_misc `F`
/// handler pins its interpreter with the credentials of whoever opened
/// `register`. Resolves and gates only; nothing is read.
/// # C: O(components)
pub fn open_exec_path_as(path: &[u8], cred: &vfs::Cred) -> Result<vfs::VfsPath, vfs::VfsError> {
    let s = vfs::path_from_bytes(path);
    let vp = super::lookup::resolve_path_raw_cred(&s, false, cred.clone())?;
    exec_permission_as(&vp, cred).map_err(|rc| vfs::VfsError::from_errno((-rc) as i32))?;
    Ok(vp)
}

/// The `may_open(..., MAY_EXEC, 0)` half of `do_open_execat`: the file-type
/// ladder, `path_noexec` (`mount -o noexec`), then the DAC test. Split out so
/// the shebang chain applies the identical gate to every interpreter it walks
/// to — Linux re-opens each one through `do_open_execat`.
/// # C: O(ngroups)
pub fn exec_permission(vp: &vfs::VfsPath) -> Result<(), i64> {
    exec_permission_as(vp, &super::cred::current_cred())
}

/// [`exec_permission`] judged with `cred`. # C: O(ngroups)
fn exec_permission_as(vp: &vfs::VfsPath, cred: &vfs::Cred) -> Result<(), i64> {
    use syscall::errno::Errno;
    crate::execveat_at::may_exec_file_type(vp.inode().file_type())
        .map_err(|e| -(e.as_i32() as i64))?;
    // `path_noexec(path)`: `(mnt->mnt_flags & MNT_NOEXEC) ||
    // (mnt->mnt_sb->s_iflags & SB_I_NOEXEC)`. `s_iflags` is the KERNEL-INTERNAL
    // word procfs/sysfs/pseudo-fs stamp at fill-super — a different field from
    // the user-visible `s_flags` `SB_NOEXEC`, and the only one those backends
    // set, so testing `s_flags` alone let an execve off /proc or /sys through.
    if let Some(m) = vp.mount_pin().map(|pin| pin.mount()) {
        if m.is_noexec() || m.sb().is_noexec() || m.sb().is_sb_i_noexec() {
            return Err(-(Errno::Eacces.as_i32() as i64));
        }
    }
    // The sandbox execute right, applied to every interpreter in a shebang
    // chain because each one is opened for execution in turn.
    crate::landlock::check(vp, ::landlock::uapi::ACCESS_FS_EXECUTE)?;
    vfs::inode_permission(vp.inode(), vfs::MAY_EXEC, cred)
        .map_err(crate::namei_common::errno_from_vfs)
}

/// The whole image of a regular file. `ENOMEM` when its buffer cannot be
/// allocated (the exec fails before its point of no return); `EIO` for a
/// non-regular file or a failed read. # C: O(size/PAGE)
pub fn read_exec_inode(inode: &vfs::InodeRef) -> Result<alloc::vec::Vec<u8>, syscall::errno::Errno> {
    if inode.file_type() != vfs::FileType::Regular { return Err(syscall::errno::Errno::Eio); }
    crate::exec_ponr::read_image(inode.size(), |off, buf| inode.read(off, buf).map_err(|_| ()))
}
