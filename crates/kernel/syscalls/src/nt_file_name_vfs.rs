//! Caller's VFS view for `nt_file_name` and `nt_dos_drive` (the open file's
//! path and the drive roots, both rendered from the caller's filesystem root)
//! and the Unix-name file-information reply built on it.

#![cfg(target_os = "oxide-kernel")]

extern crate alloc;
use alloc::string::String;

const STATUS_SUCCESS: u64 = 0;
const STATUS_BUFFER_OVERFLOW: u64 = 0x8000_0005;
const STATUS_INFO_LENGTH_MISMATCH: u64 = 0xc000_0004;
const STATUS_INVALID_HANDLE: u64 = 0xc000_0008;
const STATUS_OBJECT_TYPE_MISMATCH: u64 = 0xc000_0024;
const STATUS_ACCESS_VIOLATION: u64 = 0xc000_0005;

/// Caller's root path; `None` renders from the top of the mount tree. # C: O(1)
fn caller_root() -> Option<vfs::VfsPath> {
    sched::live::current()?.fs_root_vfs().filter(|root| root.mnt_id() != vfs::mount::MNT_ID_NONE)
}

/// Absolute path of `path` from `root`; `None` when unreachable from it. # C: O(depth)
fn render(path: &vfs::VfsPath, root: Option<&vfs::VfsPath>) -> Option<String> {
    let (rendered, reached) = vfs::mount::render_path_from_root(path, root);
    (reached && rendered.starts_with('/')).then_some(rendered)
}

/// Path of the open file `file`; `None` for an object outside the
/// filesystem tree (pipe, socket, anonymous inode). # C: O(depth)
pub(crate) fn unix_name(file: &vfs::File) -> Option<String> {
    if file.dentry().d_dname().is_some() { return None; }
    render(&vfs::VfsPath::from_file(file), caller_root().as_ref())
}

/// The caller's DOS drives: every drive-root entry whose root resolves to a
/// directory, rendered from the caller's root. The one VFS scan behind the
/// drive bitmap, the `\??` links and the mount manager. # C: O(drives × lookup)
pub(crate) fn drive_roots() -> alloc::vec::Vec<crate::nt_dos_drive::DriveRoot> {
    let root = caller_root();
    let flags = crate::nt_path::windows_lookup_flags();
    let resolve = |path: &str| crate::pathresolve::resolve_at_path(crate::pathresolve::AT_FDCWD, path, flags).ok();
    let names = resolve(crate::nt_dos_drive::DRIVE_ROOT).map(|dir| crate::nt_dos_drive::drive_root_names(dir.inode())).unwrap_or_default();
    crate::nt_dos_drive::drive_roots(names, |drive| {
        let dir = resolve(drive)?;
        if dir.inode().file_type() != vfs::FileType::Directory { return None; }
        render(&dir, root.as_ref())
    })
}

/// NT object name of the open file `file`. # C: O(depth + drives × lookup)
pub(crate) fn object_name(file: &vfs::File) -> Option<String> {
    let path = unix_name(file)?;
    Some(crate::nt_file_name::object_name(&path, &drive_roots()))
}

/// Unix name of a file handle; needs no access right. A handle without a
/// filesystem path is the wrong object type. # C: O(depth)
pub(crate) fn query_unix_name(table: &sched::nt_object::NtHandleTable, native: sched::nt_object::NtHandle, io_status: u64, information: u64, length: u32) -> u64 {
    let Some(object) = table.get(native, 0) else { return STATUS_INVALID_HANDLE; };
    let name = object.file().filter(|_| object.kind() == sched::nt_object::NtObjectType::File)
        .and_then(|file| crate::nt_file_name_vfs::unix_name(&file));
    let Some(name) = name else { crate::nt_file::write_io_status(io_status, STATUS_OBJECT_TYPE_MISMATCH, 0); return STATUS_OBJECT_TYPE_MISMATCH; };
    let (fit, record) = crate::nt_file_name::unix_name_record(&name, length as usize);
    let status = match fit {
        crate::nt_file_name::NameFit::LengthMismatch => STATUS_INFO_LENGTH_MISMATCH,
        crate::nt_file_name::NameFit::Overflow { .. } => STATUS_BUFFER_OVERFLOW,
        crate::nt_file_name::NameFit::Complete => STATUS_SUCCESS,
    };
    if !record.is_empty() && uaccess::copy_to_user(information, &record).is_err() {
        crate::nt_file::write_io_status(io_status, STATUS_ACCESS_VIOLATION, 0);
        return STATUS_ACCESS_VIOLATION;
    }
    crate::nt_file::write_io_status(io_status, status, record.len() as u64);
    status
}
