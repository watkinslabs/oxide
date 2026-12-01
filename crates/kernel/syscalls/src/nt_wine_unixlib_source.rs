//! On-demand source for Wine Unix library loads: the process search order
//! plus VFS reads at load time. Both query routes enter here.

#![cfg(target_os = "oxide-kernel")]

use alloc::vec::Vec;

/// Resolve and map `object` (a normalized `<name>.so`) and its closure for
/// the current NT process. No recorded search order means no Unix library.
/// # C: O(native dependency closure * search dirs)
pub(crate) fn load(cur: &sched::Task, object: &[u8], as_: &vmm::AddressSpace)
    -> Result<elf_load::unixlib::MappedUnixlibObject, elf_load::LoadError> {
    let search = cur.thread_group.nt_unixlib_search().ok_or(elf_load::LoadError::Enoexec)?;
    elf_load::unixlib::load_named(&search, object, as_, read_library)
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

fn read_library(path: &[u8]) -> Option<Vec<u8>> {
    let vp = open_library(path)?;
    crate::pathresolve::read_exec_inode(vp.inode())
}
