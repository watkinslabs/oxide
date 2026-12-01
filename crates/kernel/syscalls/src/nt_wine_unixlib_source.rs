//! Unix library resolution for the Wine queries: the process search order
//! names the path the process dynamic loader opens (`31y§1`).

#![cfg(target_os = "oxide-kernel")]

use alloc::vec::Vec;

/// Absolute path of `object` (a normalized `<name>.so`) in the module
/// directory of the process search order; `None` without a recorded order.
/// # C: O(path components)
pub(crate) fn module_path(cur: &sched::Task, object: &[u8]) -> Option<Vec<u8>> {
    cur.thread_group.nt_unixlib_search()?.module_path(object)
}

/// Whether `object` is a library the process search order resolves.
/// # C: O(path components)
pub(crate) fn exists(cur: &sched::Task, object: &[u8]) -> bool {
    let Some(search) = cur.thread_group.nt_unixlib_search() else { return false; };
    search.module_path(object).is_some_and(|path| open_library(&path).is_some())
}

/// Open one library the way a process dynamic loader does: lookup from the
/// caller's root, read access, and a mount that permits executable mappings.
fn open_library(path: &[u8]) -> Option<vfs::VfsPath> {
    let text = core::str::from_utf8(path).ok()?;
    let vp = crate::pathresolve::resolve_path_raw(text, false).ok()?;
    if vp.inode().file_type() != vfs::FileType::Regular { return None; }
    if crate::landlock::check(&vp, ::landlock::uapi::ACCESS_FS_READ_FILE).is_err() { return None; }
    vfs::inode_permission(vp.inode(), vfs::MAY_READ, &crate::pathresolve::current_cred()).ok()?;
    if let Some(mount) = vp.mount_pin().map(|pin| pin.mount()) {
        if mount.is_noexec() || mount.sb().is_noexec() || mount.sb().is_sb_i_noexec() { return None; }
    }
    Some(vp)
}
