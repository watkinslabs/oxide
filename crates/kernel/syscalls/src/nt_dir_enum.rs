//! `NtQueryDirectoryFile` adapter: reads the directory and stats entries for
//! the search `nt_dir_listing` decides, and copies the records out.

#![cfg(target_os = "oxide-kernel")]

extern crate alloc;
use alloc::{string::String, vec::Vec};
use sched::nt_object::DirName;
use crate::nt_dir_listing::{self as listing, EntryInfo};
use crate::nt_dir_query::STATUS_NO_SUCH_FILE;
use crate::nt_file_status::{STATUS_ACCESS_VIOLATION, STATUS_INVALID_PARAMETER};

const FILE_LIST_DIRECTORY: u32 = 0x0001;
pub(crate) const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;

/// Names of `dir`, read from its start without moving the file position.
/// # C: O(entries)
fn read_names(dir: &vfs::File, parent_ino: u64) -> Vec<String> {
    struct Collect(Vec<String>);
    impl vfs::DirEmit for Collect {
        fn emit(&mut self, name: &str, _ino: u64, _kind: vfs::FileType, _next: u64) -> bool { self.0.push(String::from(name)); true }
    }
    let mut names = Collect(Vec::new());
    let mut pos = 0;
    loop {
        let before = names.0.len();
        let (result, next) = vfs::readdir_dots(dir, dir.inode().ino(), parent_ino, pos, &mut names);
        if result.is_err() || names.0.len() == before || next == pos { break; }
        pos = next;
    }
    names.0
}

/// Stat of entry `name` below `base` as an NT listing reports it: a link
/// is followed (a dangling one is no entry); a link to a directory and a
/// mount point are reparse points. # C: O(lookup)
fn entry_info(base: &vfs::VfsPath, name: &DirName, dir_dev: vfs::Devt) -> Option<EntryInfo> {
    let link = crate::pathresolve::resolve_entry(base, &name.long, false).ok()?;
    let is_link = link.inode().file_type() == vfs::FileType::Symlink;
    let entry = if is_link { crate::pathresolve::resolve_entry(base, &name.long, true).ok()? } else { link };
    let stat = vfs::generic_fillattr(entry.inode(), &vfs::IDENTITY);
    let tag = reparse_tag(is_link, &entry, &stat);
    let mut attributes = entry.inode().windows_attributes().raw();
    if tag != 0 { attributes |= FILE_ATTRIBUTE_REPARSE_POINT; }
    Some(EntryInfo { stat: crate::nt_file_info::NtFileStat::entry(&stat, attributes, dir_dev), reparse_tag: tag })
}

/// Reparse tag a by-name query reports for `entry` (`stat`), reached
/// through a symbolic link when `is_link`: a link to a directory, or a
/// mount point; 0 otherwise. # C: O(lookup)
pub(crate) fn reparse_tag(is_link: bool, entry: &vfs::VfsPath, stat: &vfs::Kstat) -> u32 {
    if entry.inode().reparse_tag() != 0 { return entry.inode().reparse_tag(); }
    let directory = entry.inode().file_type() == vfs::FileType::Directory;
    listing::reparse_tag_of(is_link, directory, || is_mount_point(entry, stat))
}

/// A directory whose parent is on another device, or is itself (a root).
fn is_mount_point(dir: &vfs::VfsPath, stat: &vfs::Kstat) -> bool {
    crate::pathresolve::resolve_entry(dir, "..", true).ok().is_some_and(|parent| {
        let up = vfs::generic_fillattr(parent.inode(), &vfs::IDENTITY);
        up.dev != stat.dev || up.ino == stat.ino
    })
}

/// `search` = (`FileName` filter, `ReturnSingleEntry`, `RestartScan`).
/// # C: O(entries × lookup)
pub(crate) fn query(cur: &sched::Task, handle: u32, io_status: u64, information: u64, length: u32, class: u32,
                    search: (Option<Vec<u16>>, bool, bool)) -> u64 {
    let layout = match listing::admit_class(class, length) { Ok(layout) => layout, Err(status) => return status };
    if information == 0 || io_status == 0 { return STATUS_ACCESS_VIOLATION; }
    let table = cur.thread_group.nt_handles();
    let object = match table.get_checked(sched::nt_object::NtHandle::from_raw(handle), None, FILE_LIST_DIRECTORY) {
        Ok(object) => object, Err(error) => return u64::from(error.status()),
    };
    let Some(file) = object.file() else { return STATUS_INVALID_PARAMETER; };
    if file.inode().file_type() != vfs::FileType::Directory { return STATUS_INVALID_PARAMETER; }
    let _ = uaccess::put_user_u64(io_status + 8, 0);
    let parent_ino = file.dentry().parent().and_then(|d| d.inode()).map(|i| i.ino()).unwrap_or_else(|| file.inode().ino());
    let (mut state, begun) = listing::begin(object.take_dir_search(), search.0, search.2,
        |mask| listing::snapshot(read_names(&file, parent_ino), mask));
    let (bytes, status) = match begun {
        Ok(()) => {
            let base = vfs::VfsPath::from_file(&file);
            let dir_dev = vfs::generic_fillattr(file.inode(), &vfs::IDENTITY).dev;
            listing::fill(&mut state, &layout, length as usize, search.1, |name| entry_info(&base, name, dir_dev))
        }
        Err(status) => (Vec::new(), status),
    };
    object.put_dir_search(state);
    if !bytes.is_empty() && uaccess::copy_to_user(information, &bytes).is_err() { return STATUS_ACCESS_VIOLATION; }
    if status != STATUS_NO_SUCH_FILE { crate::nt_file::write_io_status(io_status, status, bytes.len() as u64); }
    status
}

/// `path` with each element spelled as a generated alias that names no
/// entry replaced by the entry carrying that alias. # C: O(depth × lookup), plus a directory read per alias
pub(crate) fn expand_aliases(cur: &sched::Task, path: &str) -> String {
    if !path.split('/').any(listing::names_alias) { return String::from(path); }
    let flags = crate::nt_path::windows_lookup_flags();
    let resolve = |p: &str| crate::pathresolve::resolve_at_path(crate::pathresolve::AT_FDCWD, p, flags).ok();
    let mut out = String::new();
    for (index, element) in path.split('/').enumerate() {
        if index != 0 { out.push('/'); }
        let parent_len = out.len();
        out.push_str(element);
        if !listing::names_alias(element) || resolve(&out).is_some() { continue; }
        let parent = if parent_len <= 1 { String::from("/") } else { String::from(&out[..parent_len - 1]) };
        let Some(dir) = resolve(&parent) else { continue; };
        let Some(cred) = crate::pathresolve::file_cred_for(cur) else { continue; };
        let Ok(file) = vfs::file::open_file_path(&dir, vfs::OpenFlags::O_RDONLY | vfs::OpenFlags::O_DIRECTORY, cred, None) else { continue; };
        let parent_ino = file.dentry().parent().and_then(|d| d.inode()).map(|i| i.ino()).unwrap_or_else(|| file.inode().ino());
        if let Some(long) = listing::alias_target(read_names(&file, parent_ino), element) {
            out.truncate(parent_len);
            out.push_str(&long);
        }
    }
    out
}
