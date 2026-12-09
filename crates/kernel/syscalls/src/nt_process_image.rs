//! Image open for NT process creation: the name is opened for read through the
//! Windows lookup, as a GENERIC_READ file open would be; the image section, not
//! a POSIX execute bit, decides what runs (`31h`).
#![cfg(all(target_os = "oxide-kernel", target_arch = "x86_64"))]

use vfs::OpenFlags;

/// Resolve `path` (VFS spelling) with Windows lookup rules, require read
/// permission, and return the image bytes and the opened path. `Err` is the
/// NTSTATUS a failed file open reports for the same name.
/// # C: O(components) + O(size/PAGE); # Sleeps: yes
/// # Ctx: NT syscall work fn, IRQs on, no lock held
pub(crate) fn open_for_read(cur: &sched::Task, path: &str) -> Result<(alloc::vec::Vec<u8>, vfs::VfsPath), u64> {
    // A failed image open reports like every other failed NT file open.
    open(path).inspect_err(|status|
        crate::nt_file::report_open_failure(cur.thread_group.leader_pid().tid as u64, path, *status))
}

fn open(path: &str) -> Result<(alloc::vec::Vec<u8>, vfs::VfsPath), u64> {
    let vp = crate::pathresolve::resolve_at_path(crate::pathresolve::AT_FDCWD, path,
        crate::nt_path::windows_lookup_flags()).map_err(|rv| crate::nt_file::lookup_failure_status(path, rv))?;
    if let Some(rv) = crate::open_common::enforce_open_perm(&vp, OpenFlags::O_RDONLY.bits(), false) {
        return Err(crate::nt_file_policy::status_from_errno(rv));
    }
    if vp.inode().file_type() == vfs::FileType::Directory { return Err(crate::nt_file_status::STATUS_FILE_IS_A_DIRECTORY); }
    // A name that opens but cannot back an image section fails as the section
    // creation over it would.
    let blob = crate::pathresolve::read_exec_inode(vp.inode()).map_err(|e| match e {
        syscall::errno::Errno::Enomem => crate::nt_dispatch::STATUS_NO_MEMORY,
        _ => crate::nt_section_image::STATUS_INVALID_FILE_FOR_SECTION,
    })?;
    Ok((blob, vp))
}
