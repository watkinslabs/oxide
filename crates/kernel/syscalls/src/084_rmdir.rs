// 084 rmdir — one syscall, one file (docs/53 §0). Moved verbatim from namei.rs.
// Hosts the shared do_rmdir core (also used by 263_unlinkat AT_REMOVEDIR).

#![cfg(target_os = "oxide-kernel")]

use syscall::SyscallArgs;
use crate::namei_common::{
    lookup_child_dentry, errno_from_vfs, parent_mount_readonly, read_user_path,
    resolve_rmdir_parent_at,
};

/// Single rmdir core — both `rmdir(2)` (slot 84, x86 legacy) and
/// `unlinkat(…, AT_REMOVEDIR)` (the only form aarch64 has) delegate
/// here so the two ABI entry points can never diverge (Linux routes
/// both through `do_rmdirat`).
/// Pseudo-fs dirs (cgroupfs, …) own their rmdir; ext4 dirs go to the
/// ext4 backend; everything else is read-only.
/// # C: O(1)
pub(crate) fn do_rmdir_at(dirfd: i32, raw: &str) -> i64 {
    if let Some(rv) = crate::namei_common::rmdir_dot_errno(raw) { return rv; }
    let (parent, name) = match resolve_rmdir_parent_at(dirfd, raw) {
        Ok(x) => x, Err(rv) => return rv,
    };
    // The removal right is a property of the containing directory: a rule
    // granting it on the victim itself must not authorise removing the victim.
    if let Err(rv) = crate::landlock::check_parent(&parent,
        ::landlock::uapi::ACCESS_FS_REMOVE_DIR) { return rv; }
    if parent_mount_readonly(&parent) {
        return -(syscall::errno::Errno::Erofs.as_i32() as i64);
    }
    let _write = match parent.write_guard() {
        Ok(g) => g, Err(e) => return errno_from_vfs(e),
    };
    loop {
        let mut delegated = vfs::file::DelegatedInode::new();
        let parent_lock = parent.inode().inode_lock();
        let victim = match lookup_child_dentry(&parent, &name) {
            Ok(v) => v, Err(rv) => return rv,
        };
        if let Err(e) = crate::path_ops_policy::check_remove_victim_exists(victim.is_some()) {
            return -(e.as_i32() as i64);
        }
        let Some(victim) = victim else { return errno_from_vfs(vfs::VfsError::Enoent); };
        let Some(inode) = victim.inode() else { return errno_from_vfs(vfs::VfsError::Enoent); };
        let cred = crate::pathresolve::current_cred();
        if let Err(e) = vfs::namei::may_delete_dentry(parent.inode(), &victim, true, &cred) {
            return errno_from_vfs(e);
        }
        if victim.is_mounted() { return errno_from_vfs(vfs::VfsError::Ebusy); }
        if let Err(e) = vfs::file::try_break_deleg(parent.inode(), &mut delegated) {
            drop(parent_lock);
            if !delegated.is_delegated() { return errno_from_vfs(e); }
            if let Err(e) = vfs::file::break_deleg_wait(&mut delegated) { return errno_from_vfs(e); }
            continue;
        }
        if let Err(e) = parent.inode().rmdir_with_victim(&name, &inode) { return errno_from_vfs(e); }
        vfs::d_invalidate(&victim);
        vfs::dcache::d_unlink(&victim);
        drop(parent_lock);
        vfs::fire_dirent_delete(parent.inode(), &name, true);
        return 0;
    }
}

/// `rmdir(path)` slot 84 (x86 legacy; absent on aarch64).
/// # C: O(1)
pub fn sys_rmdir(args: &SyscallArgs) -> i64 {
    // D1/D2: PATH_MAX errno contract (EFAULT/ENOENT-on-empty/ENAMETOOLONG).
    let raw = match read_user_path(args.a0) {
        Ok(s) => s, Err(rv) => return rv,
    };
    do_rmdir_at(crate::pathresolve::AT_FDCWD, &raw)
}
