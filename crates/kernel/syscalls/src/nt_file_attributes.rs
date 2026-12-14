//! `NtQueryAttributesFile` / `NtQueryFullAttributesFile`: stat a file by
//! name without opening it; a link to a directory and a mount point
//! report the reparse-point attribute, as directory listings do.

#![cfg(target_os = "oxide-kernel")]

use crate::nt_file_status::{STATUS_ACCESS_VIOLATION, STATUS_INVALID_PARAMETER};

const STATUS_SUCCESS: u64 = 0;
const STATUS_INVALID_INFO_CLASS: u64 = 0xc000_0003;

/// Basic (`full` = network-open) record of the file `attributes` names;
/// the name passes the open's element syntax first. # C: O(path)
pub(crate) fn query(cur: &sched::Task, attributes: u64, information: u64, full: bool) -> u64 {
    if attributes == 0 || information == 0 { return STATUS_ACCESS_VIOLATION; }
    let table = cur.thread_group.nt_handles();
    if let Some(Err(status)) = crate::nt_file::object_name(attributes).map(|(root, raw)| crate::nt_file_name_syntax::check(&raw, root != 0)) { return status; }
    let Some(path) = crate::nt_file::object_path_with_root(attributes, &table) else { return STATUS_INVALID_PARAMETER; };
    let path = match crate::nt_reparse_path::resolve(cur, &path, crate::nt_reparse_path::FILE_OPEN_REPARSE_POINT) {
        Ok(path) => path,
        Err(status) => return status,
    };
    let path = crate::nt_dir_enum::expand_aliases(cur, &path);
    let lookup = crate::pathresolve::resolve_at_path(crate::pathresolve::AT_FDCWD, &path, crate::nt_path::windows_lookup_flags());
    let vp = match lookup { Ok(vp) => vp, Err(rv) => return crate::nt_file::lookup_failure_status(&path, rv) };
    let file_type = vp.inode().file_type();
    if file_type != vfs::FileType::Regular && file_type != vfs::FileType::Directory { return STATUS_INVALID_INFO_CLASS; }
    let mut link_flags = crate::nt_path::windows_lookup_flags();
    link_flags.no_follow_final = true;
    let is_link = crate::pathresolve::resolve_at_path(crate::pathresolve::AT_FDCWD, &path, link_flags)
        .is_ok_and(|link| link.inode().file_type() == vfs::FileType::Symlink);
    let mut stat = crate::nt_file::nt_stat(vp.inode());
    // A link to a directory and a mount point are reparse points by name.
    if crate::nt_dir_enum::reparse_tag(is_link, &vp, &vfs::generic_fillattr(vp.inode(), &vfs::IDENTITY)) != 0 {
        stat.attributes |= crate::nt_dir_enum::FILE_ATTRIBUTE_REPARSE_POINT;
    }
    let mut out = [0u8; crate::nt_file_info::NETWORK_OPEN_SIZE];
    let len = if full { stat.put_network_open(&mut out); out.len() } else { stat.put_basic(&mut out[..crate::nt_file_info::BASIC_SIZE]); crate::nt_file_info::BASIC_SIZE };
    if uaccess::copy_to_user(information, &out[..len]).is_err() { STATUS_ACCESS_VIOLATION } else { STATUS_SUCCESS }
}
