//! Kernel half of the disposition, rename and link classes: facts about the
//! file and the target name, then the one VFS operation.

use alloc::{string::String, sync::Arc, vec};
use super::*;
use crate::namei_common::last_component;

/// Mode bits that make a file writable for the read-only rule.
const WRITE_MODE_BITS: u32 = 0o222;
/// Longest name a record may carry, in bytes.
const MAX_NAME_BYTES: usize = 32_766;

/// Answer one disposition, rename or link class; `None` for other classes.
/// # C: O(name + directory entries)
pub(crate) fn set(cur: &sched::Task, handle: u32, class: u32, information: u64, length: u32, io_status: u64) -> Option<u64> {
    if !answers(class) { return None; }
    if length < minimum_length(class) { return Some(STATUS_INVALID_PARAMETER_3); }
    let table = cur.thread_group.nt_handles();
    let access = crate::nt_file_policy::set_information_access(class);
    let object = match table.get_checked(sched::nt_object::NtHandle::from_raw(handle), None, access) { Ok(object) => object, Err(error) => return Some(u64::from(error.status())) };
    let Some(file) = object.file() else { return Some(u64::from(crate::nt_file_status::STATUS_OBJECT_TYPE_MISMATCH)); };
    let word = if class == FILE_DISPOSITION_INFORMATION {
        let mut byte = [0u8; 1];
        if uaccess::copy_from_user(&mut byte, information).is_err() { return Some(STATUS_INVALID_PARAMETER); }
        u32::from(byte[0])
    } else { match uaccess::get_user_u32(information) { Ok(word) => word, Err(_) => return Some(STATUS_INVALID_PARAMETER) } };
    let flags = record_flags(class, word);
    let status = if matches!(class, FILE_DISPOSITION_INFORMATION | FILE_DISPOSITION_INFORMATION_EX) {
        dispose(&object, &file, flags)
    } else { name(cur, &file, is_link(class), flags, information, length) };
    if status == STATUS_SUCCESS { crate::nt_file::write_io_status(io_status, STATUS_SUCCESS, 0); }
    Some(status)
}

fn writable(inode: &vfs::Inode) -> bool { u32::from(inode.i_mode()) & WRITE_MODE_BITS != 0 }

fn kind(file: &vfs::File) -> Kind {
    match file.inode().file_type() {
        vfs::FileType::Regular => Kind::Regular { writable: writable(file.inode()) },
        vfs::FileType::Directory => Kind::Directory { empty: directory_empty(file) },
        _ => Kind::Special,
    }
}

/// Stops at the first entry that is neither `.` nor `..`.
struct AnyEntry(bool);

impl vfs::DirEmit for AnyEntry {
    fn emit(&mut self, name: &str, _ino: u64, _kind: vfs::FileType, _next: u64) -> bool {
        if name == "." || name == ".." { return true; }
        self.0 = true;
        false
    }
}

fn directory_empty(file: &vfs::File) -> bool {
    let parent = file.dentry().parent().and_then(|dentry| dentry.inode()).map_or(file.inode().ino(), |inode| inode.ino());
    let mut any = AnyEntry(false);
    let (result, _) = vfs::readdir_dots(file, file.inode().ino(), parent, 0, &mut any);
    result.is_ok() && !any.0
}

/// Reconstruct the source name with the filesystem's stored spelling. A
/// Windows case-insensitive open may carry a dentry created from the query
/// spelling, while the Linux rename owner consumes the directory's exact
/// entry name.
fn source_path(file: &vfs::File) -> String {
    let dentry = file.dentry();
    let Some(parent) = dentry.parent() else { return vfs::path_from_bytes(&dentry.absolute_path()); };
    let Some(parent_inode) = parent.inode() else { return vfs::path_from_bytes(&dentry.absolute_path()); };
    let wanted = dentry.name();
    let stored = vfs::namei::stored_name_casefold(&parent_inode, &wanted).unwrap_or(wanted);
    let mut bytes = parent.absolute_path();
    if bytes.last().copied() != Some(b'/') { bytes.push(b'/'); }
    bytes.extend_from_slice(stored.as_bytes());
    vfs::path_from_bytes(&bytes)
}

fn dispose(object: &Arc<sched::nt_object::NtObject>, file: &vfs::File, flags: u32) -> u64 {
    let mapped = file.inode().windows_share_context().has_mapping_claim();
    if let Some(status) = disposition_status(flags, mapped, kind(file)) { return status; }
    let Some(state) = object.delete_on_close() else { return STATUS_INVALID_PARAMETER; };
    state.set_disposition(flags);
    STATUS_SUCCESS
}

/// The target path a rename or link record names, relative to its root
/// directory handle when it gives one. # C: O(name)
fn target_path(cur: &sched::Task, information: u64, length: u32) -> Result<String, u64> {
    let root = uaccess::get_user_u64(information + NAME_RECORD_ROOT).map_err(|_| STATUS_INVALID_PARAMETER)?;
    let name_len = uaccess::get_user_u32(information + NAME_RECORD_LENGTH).map_err(|_| STATUS_INVALID_PARAMETER)? as usize;
    if name_len == 0 || name_len & 1 != 0 || name_len > MAX_NAME_BYTES || name_len > (length as usize).saturating_sub(NAME_RECORD_NAME as usize) {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let mut bytes = vec![0u8; name_len];
    uaccess::copy_from_user(&mut bytes, information + NAME_RECORD_NAME).map_err(|_| STATUS_INVALID_PARAMETER)?;
    let units: alloc::vec::Vec<u16> = bytes.chunks_exact(2).map(|pair| u16::from_le_bytes([pair[0], pair[1]])).collect();
    let raw = String::from_utf16(&units).map_err(|_| STATUS_INVALID_PARAMETER)?;
    let path = crate::nt_path::normalize_path(&crate::nt_file_name_vfs::drive_spelling(raw)).ok_or(STATUS_INVALID_PARAMETER)?;
    if path.starts_with('/') { return if root == 0 { Ok(path) } else { Err(crate::nt_directory_abi::STATUS_OBJECT_PATH_SYNTAX_BAD) }; }
    if root == 0 || root > u32::MAX as u64 { return Err(crate::nt_directory_abi::STATUS_OBJECT_PATH_SYNTAX_BAD); }
    let directory = cur.thread_group.nt_handles().get(sched::nt_object::NtHandle::from_raw(root as u32), 0).ok_or(crate::nt_wait_handles::STATUS_INVALID_HANDLE)?;
    let base = directory.file().filter(|file| file.inode().file_type() == vfs::FileType::Directory)
        .ok_or(crate::nt_wait_handles::STATUS_OBJECT_TYPE_MISMATCH)?;
    let base = String::from_utf8(base.dentry().absolute_path()).map_err(|_| STATUS_INVALID_PARAMETER)?;
    crate::nt_path::resolve_object_path(Some(&base), &path).ok_or(STATUS_INVALID_PARAMETER)
}

fn name(cur: &sched::Task, file: &vfs::File, link: bool, flags: u32, information: u64, length: u32) -> u64 {
    let target = match target_path(cur, information, length) { Ok(path) => path, Err(status) => return status };
    // Wildcards are directory-query syntax, never a legal rename/link name.
    // Reject them before the VFS sees the path; otherwise a case-sensitive
    // backend turns the malformed target into ENOENT/ERROR_PATH_NOT_FOUND.
    if target.split('/').any(|component| component.contains('*') || component.contains('?')) {
        return crate::nt_file_name_syntax::STATUS_OBJECT_NAME_INVALID;
    }
    let held = crate::pathresolve::resolve_at_path(crate::pathresolve::AT_FDCWD, &target, crate::nt_path::windows_lookup_flags()).ok();
    let facts = held.as_ref().map(|path| {
        let inode = path.inode();
        Target { same_file: Arc::ptr_eq(inode, file.inode()), regular: inode.file_type() == vfs::FileType::Regular,
            writable: writable(inode), open: inode.windows_close_context().opens() != 0 }
    });
    let source_directory = file.inode().file_type() == vfs::FileType::Directory;
    let remove_target = match name_step(link, flags, source_directory, facts) {
        NameStep::Done(status) => return status,
        NameStep::Proceed { remove_target } => remove_target,
    };
    if remove_target {
        // The NT probe above is case-insensitive, while the Unix unlink
        // owner consumes the stored spelling. Recover that spelling from the
        // resolved parent before removing a differently-cased target.
        let unlink_target = held.as_ref().and_then(|path| {
            let parent = path.dentry().parent()?;
            let wanted = last_component(&target);
            let parent_inode = parent.inode()?;
            let stored = vfs::namei::stored_name_casefold(&parent_inode, wanted)?;
            let mut bytes = parent.absolute_path();
            if bytes.last().copied() != Some(b'/') { bytes.push(b'/'); }
            bytes.extend_from_slice(stored.as_bytes());
            String::from_utf8(bytes).ok()
        }).unwrap_or_else(|| target.clone());
        let rv = crate::s087_unlink::unlink_at(crate::pathresolve::AT_FDCWD, &unlink_target);
        if rv != 0 { return crate::nt_file_policy::status_from_errno(rv); }
        if let Some(path) = held.as_ref() {
            if let Some(parent) = path.dentry().parent() {
                if let Some(parent_inode) = parent.inode() {
                    crate::namei_common::drop_child_cache(&vfs::VfsPath::anonymous(
                        parent.clone(), parent_inode), last_component(&target));
                }
            }
        }
    }
    // The case-insensitive probe can leave a positive alias for the target
    // name. Drop that alias before the ordinary rename walk: a case-only NT
    // rename must reach the filesystem as a real spelling change, rather than
    // being mistaken for the Linux same-dentry no-op.
    if facts.is_some_and(|target| target.same_file) {
        if let Some(path) = held.as_ref() {
            if let Some(parent) = path.dentry().parent() {
                if let Some(parent_inode) = parent.inode() {
                    crate::namei_common::drop_child_cache(&vfs::VfsPath::anonymous(
                        parent.clone(), parent_inode), last_component(&target));
                }
            }
        }
    }
    let source = source_path(file);
    let rv = if link {
        crate::s086_link::link_path_at(&vfs::VfsPath::from_file(file), crate::pathresolve::AT_FDCWD, &target)
    } else {
        crate::s082_rename::rename_kernel_paths(&source, &target, 0)
    };
    if rv == 0 { STATUS_SUCCESS } else { crate::nt_file_policy::status_from_errno(rv) }
}
