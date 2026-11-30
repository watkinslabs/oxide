// 433 fspick — one syscall, one file (docs/53 §0). Moved verbatim from fsmount.rs.
#![cfg(target_os = "oxide-kernel")]

use syscall::SyscallArgs;
use syscall::errno::Errno;

use crate::fsmount_common::*;

/// `sys_fspick(dirfd, path, flags)` — slot 433. Opens an `fs_context` for
/// the EXISTING mount at `path` (for reconfiguration via fsconfig). The context
/// is a RECONFIGURE context bound to the picked mount's LIVE superblock + root
/// dentry (superblock D15, Linux `fs_context_for_reconfigure`), so a later
/// `fsconfig(CMD_RECONFIGURE)` actually reconfigures THAT fs in place.
/// `FSPICK_CLOEXEC = 1`.
/// # C: O(N_mounts)
pub fn sys_fspick(args: &SyscallArgs) -> i64 {
    if let Some(rv) = may_mount_or_eperm() { return rv; }  // Linux may_mount (D49)
    let f = match crate::fspick_policy::parse(args.a2) { Ok(f) => f, Err(rv) => return rv };
    // `dirfd` is honoured (the old shim resolved `path` against the cwd
    // regardless) and the pathname is read through the ordinary `*at` reader
    // rather than a 256-byte private cap that turned a long-but-legal path into
    // ENAMETOOLONG.
    let picked = match crate::pathresolve::resolve_at_lookup(args.a0 as i32, args.a1,
        vfs::LookupFlags {
            empty: f.empty,
            follow: f.follow,
            no_follow_final: !f.follow,
            no_automount: !f.automount,
            ..Default::default()
        }) {
        Ok(p) => p, Err(rv) => return rv,
    };
    let mnt = match picked.mount_pin().map(|pin| pin.mount()) {
        Some(m) => m, None => return -(Errno::Enoent.as_i32() as i64),
    };
    // Linux `fspick`: `if (target.mnt->mnt_root != target.dentry) -> EINVAL`.
    // The target must be a mount ROOT — reconfiguring "some directory inside a
    // filesystem" is not a thing, and the old shim silently accepted it and
    // handed back a context bound to the whole superblock.
    match mnt.mnt_root() {
        Some(root) if alloc::sync::Arc::ptr_eq(&root, picked.dentry()) => {}
        _ => return -(Errno::Einval.as_i32() as i64),
    }
    // Bind a FOR_RECONFIGURE context to the picked mount's live SB + root dentry.
    // Seed `sb_flags` with the SB's CURRENT user-settable bits (Linux fspick seeds
    // `dentry->d_sb->s_flags`) so a RECONFIGURE with no flag delta is a no-op and a
    // later "ro"/"rw" toggle re-applies cleanly; the mask is `SB_FLAGS_USER_MASK`.
    let sb = mnt.sb().clone();
    let root = match mnt.mnt_root() {
        Some(r) => r, None => return -(Errno::Einval.as_i32() as i64),
    };
    let sb_flags = sb.s_flags();
    let cred = match sched::live::current().and_then(crate::pathresolve::file_cred_for) {
        Some(cred) => cred, None => return -(Errno::Ebadf.as_i32() as i64),
    };
    let fc = match vfs::fs::FsContext::for_reconfigure_with_cred(
        sb, root, sb_flags, vfs::fs::SB_FLAGS_USER_MASK, cred.dac().clone()) {
        Ok(fc) => fc, Err(e) => return crate::namei_common::errno_from_vfs(e),
    };
    let file = vfs::fs::new_fs_context_file(fc, cred, |inode|
        vfs::dcache::d_alloc_pseudo("[fscontext]", inode, &crate::anon_dname::ANON_INODE_OPS));
    install_file(file, f.cloexec)
}
