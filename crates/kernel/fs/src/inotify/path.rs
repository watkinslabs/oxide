use core::sync::atomic::Ordering;

use syscall::errno::Errno;
use vfs::VfsPath;
use vfs::namei::root_dentry;

/// Linux `current_cred()`; the snapshot layout itself is owned by
/// `sched::Creds::to_vfs_cred`.
/// # C: O(1)
pub(super) fn current_cred() -> vfs::Cred {
    let Some(c) = sched::current() else { return vfs::Cred::root(); };
    let effective = c.security.creds.cap_effective.load(Ordering::Acquire);
    c.security.creds.to_vfs_cred(c.security.creds.fsuid.load(Ordering::Acquire),
        c.security.creds.fsgid.load(Ordering::Acquire), effective)
}

fn errno(e: Errno) -> i64 { -(e.as_i32() as i64) }

fn namespace_root() -> Result<vfs::VfsPath, i64> {
    let global = root_dentry().ok_or(errno(Errno::Enoent))?;
    let ns = vfs::mount::current_ns();
    let (mnt_id, dentry) = vfs::mount::namespace_root_path(ns, &global)
        .unwrap_or((vfs::mount::MNT_ID_NONE, global));
    let inode = dentry.inode().ok_or(errno(Errno::Enoent))?;
    vfs::VfsPath::new(mnt_id, dentry, inode, None).map_err(|e| -(e as i64))
}

fn current_start_root() -> Result<(vfs::VfsPath, vfs::VfsPath), i64> {
    let cur = sched::current().ok_or(errno(Errno::Ebadf))?;
    let snapshot = cur.fs_context_snapshot().ok_or(errno(Errno::Enoent))?;
    let root = match snapshot.root_vfs() { Some(root) => root, None => namespace_root()? };
    let start = snapshot.cwd_vfs().unwrap_or_else(|| root.clone());
    Ok((start, root))
}

pub(super) fn resolve_watch_path(raw: &str, no_follow_final: bool, only_dir: bool) -> Result<VfsPath, i64> {
    let (start, root) = current_start_root()?;
    resolve_watch_path_at(
        &start, &root,
        raw,
        no_follow_final,
        only_dir,
        current_cred(),
    )
}

pub(crate) fn resolve_watch_path_at(
    start: &vfs::VfsPath,
    root: &vfs::VfsPath,
    raw: &str,
    no_follow_final: bool,
    only_dir: bool,
    cred: vfs::Cred,
) -> Result<VfsPath, i64> {
    let flags = vfs::LookupFlags {
        no_follow_final,
        follow: !no_follow_final,
        directory: only_dir,
        ..Default::default()
    };
    vfs::path_lookup_owned_cred(
        start, root,
        raw,
        flags,
        cred.clone(),
    ).and_then(|p| {
        vfs::inode_permission(p.inode(), vfs::MAY_READ, &cred)?;
        Ok(p)
    }).map_err(|e| -(e as i64))
}
