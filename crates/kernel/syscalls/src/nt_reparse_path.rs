//! NT name-surrogate reparse routing before the ordinary VFS walk.

#![cfg(target_os = "oxide-kernel")]

extern crate alloc;
use alloc::{string::String, vec::Vec};

pub(crate) const FILE_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
const IO_REPARSE_TAG_MOUNT_POINT: u32 = 0xa000_0003;
const IO_REPARSE_TAG_SYMLINK: u32 = 0xa000_000c;
const SYMLINK_FLAG_RELATIVE: u32 = 1;
const STATUS_IO_REPARSE_DATA_INVALID: u64 = 0xc000_0278;
const STATUS_IO_REPARSE_TAG_NOT_HANDLED: u64 = 0xc000_0279;
const STATUS_OBJECT_NAME_INVALID: u64 = 0xc000_0033;
const STATUS_REPARSE_POINT_NOT_RESOLVED: u64 = 0xc000_0280;
const MAX_REPARSE: usize = 32;

/// Rewrite NT name-surrogate components into their substitute path before the
/// VFS lookup. Mount points and relative symlinks route; unsupported tags
/// return the native reparse status. The final supported component is
/// preserved when `FILE_OPEN_REPARSE_POINT` asks for the tagged object.
/// # C: O(components × reparses)
pub(crate) fn resolve(_cur: &sched::Task, input: &str, options: u32) -> Result<String, u64> {
    let mut path = String::from(input);
    for _ in 0..MAX_REPARSE {
        let components: Vec<&str> = path.split('/').filter(|part| !part.is_empty()).collect();
        let mut prefix = String::new();
        let mut changed = false;
        for index in 0..components.len() {
            prefix.push('/');
            prefix.push_str(components[index]);
            let flags = crate::nt_path::windows_lookup_flags();
            let Some(entry) = crate::pathresolve::resolve_at_path(crate::pathresolve::AT_FDCWD, &prefix, vfs::LookupFlags {
                no_follow_final: true, ..flags
            }).ok() else { break };
            let tag = entry.inode().reparse_tag();
            let vfs_symlink = entry.inode().file_type() == vfs::FileType::Symlink;
            if tag == 0 && !vfs_symlink { continue; }
            let final_component = index + 1 == components.len();
            if !vfs_symlink && tag != IO_REPARSE_TAG_MOUNT_POINT && tag != IO_REPARSE_TAG_SYMLINK {
                if final_component && options & FILE_OPEN_REPARSE_POINT != 0
                    && entry.inode().file_type() != vfs::FileType::Directory { continue; }
                return Err(STATUS_IO_REPARSE_TAG_NOT_HANDLED);
            }
            if final_component && options & FILE_OPEN_REPARSE_POINT != 0 { continue; }
            let data = entry.inode().reparse_data();
            let parent = prefix.rfind('/').map(|at| if at == 0 { "/" } else { &prefix[..at] }).unwrap_or("/");
            let (target, target_trailing) = if vfs_symlink {
                let target = entry.inode().readlink().map_err(|_| STATUS_IO_REPARSE_DATA_INVALID)?;
                let target = String::from_utf8(target).map_err(|_| STATUS_IO_REPARSE_DATA_INVALID)?;
                let trailing = target.ends_with('/') || target.ends_with('\\');
                (target, trailing)
            } else if tag == IO_REPARSE_TAG_MOUNT_POINT {
                (mount_target(&data)?, false)
            } else {
                symlink_target(&data)?
            };
            // A mount-point substitute names the volume object, not a VFS
            // pathname. Resolve that canonical volume link through the
            // drive registry before joining the target to the parent.
            let target = crate::nt_dos_drive::volume_drive_path(&target, &crate::nt_file_name_vfs::drive_roots())
                .unwrap_or(target);
            let target = crate::nt_path::resolve_object_path(Some(parent), &target)
                .ok_or(STATUS_IO_REPARSE_DATA_INVALID)?;
            let suffix = components[index + 1..].join("/");
            path = if suffix.is_empty() {
                if target_trailing && target != "/" { target + "/" } else { target }
            } else if target.ends_with('/') {
                target + &suffix
            } else {
                target + "/" + &suffix
            };
            changed = true;
            break;
        }
        if !changed { return Ok(path); }
    }
    Err(STATUS_REPARSE_POINT_NOT_RESOLVED)
}

fn mount_target(data: &[u8]) -> Result<String, u64> {
    if data.len() < 16 || u32::from_le_bytes(data[0..4].try_into().unwrap_or([0; 4])) != IO_REPARSE_TAG_MOUNT_POINT {
        return Err(STATUS_IO_REPARSE_DATA_INVALID);
    }
    let data_length = usize::from(u16::from_le_bytes(data[4..6].try_into().unwrap_or([0; 2])));
    if data_length + 8 > data.len() { return Err(STATUS_IO_REPARSE_DATA_INVALID); }
    let offset = usize::from(u16::from_le_bytes(data[8..10].try_into().unwrap_or([0; 2])));
    let length = usize::from(u16::from_le_bytes(data[10..12].try_into().unwrap_or([0; 2])));
    if length == 0 || length & 1 != 0 { return Err(STATUS_IO_REPARSE_DATA_INVALID); }
    let start = 16usize.checked_add(offset).ok_or(STATUS_IO_REPARSE_DATA_INVALID)?;
    let end = start.checked_add(length).ok_or(STATUS_IO_REPARSE_DATA_INVALID)?;
    if end > data.len() { return Err(STATUS_IO_REPARSE_DATA_INVALID); }
    let units: Vec<u16> = data[start..end].chunks_exact(2)
        .map(|part| u16::from_le_bytes([part[0], part[1]])).collect();
    crate::nt_path::decode_utf16(&units).ok_or(STATUS_IO_REPARSE_DATA_INVALID)
}

fn symlink_target(data: &[u8]) -> Result<(String, bool), u64> {
    if data.len() < 20 || u32::from_le_bytes(data[0..4].try_into().unwrap_or([0; 4])) != IO_REPARSE_TAG_SYMLINK {
        return Err(STATUS_IO_REPARSE_DATA_INVALID);
    }
    let data_length = usize::from(u16::from_le_bytes(data[4..6].try_into().unwrap_or([0; 2])));
    let data_end = 8usize.checked_add(data_length).ok_or(STATUS_IO_REPARSE_DATA_INVALID)?;
    if data_end > data.len() { return Err(STATUS_IO_REPARSE_DATA_INVALID); }
    let offset = usize::from(u16::from_le_bytes(data[8..10].try_into().unwrap_or([0; 2])));
    let length = usize::from(u16::from_le_bytes(data[10..12].try_into().unwrap_or([0; 2])));
    if length & 1 != 0 { return Err(STATUS_IO_REPARSE_DATA_INVALID); }
    let start = 20usize.checked_add(offset).ok_or(STATUS_IO_REPARSE_DATA_INVALID)?;
    let end = start.checked_add(length).ok_or(STATUS_IO_REPARSE_DATA_INVALID)?;
    if end > data_end { return Err(STATUS_IO_REPARSE_DATA_INVALID); }
    let units: Vec<u16> = data[start..end].chunks_exact(2)
        .map(|part| u16::from_le_bytes([part[0], part[1]])).collect();
    let target = crate::nt_path::decode_utf16(&units).ok_or(STATUS_IO_REPARSE_DATA_INVALID)?;
    let trailing = target.ends_with('/') || target.ends_with('\\');
    let flags = u32::from_le_bytes(data[16..20].try_into().unwrap_or([0; 4]));
    if flags & SYMLINK_FLAG_RELATIVE != 0 {
        // Relative symbolic-link targets are NT path elements, not Win32
        // paths. An absolute prefix, a forward slash, or doubled separators
        // is malformed; `.` and `..` remain meaningful to the relative walk.
        let relative_body = target.strip_suffix('\\').unwrap_or(&target);
        if target.starts_with('\\') || target.starts_with('/')
            || relative_body.split('\\').any(|element| element.is_empty()
                || element.contains('/') || element.chars().any(|c| (c as u32) < 32)) {
            return Err(STATUS_OBJECT_NAME_INVALID);
        }
        return Ok((target, trailing));
    }
    if target.starts_with('\\') && target.get(..8).is_some_and(|prefix| prefix.eq_ignore_ascii_case("\\Device\\")) {
        return Err(STATUS_IO_REPARSE_DATA_INVALID);
    }
    if !target.starts_with('\\') && !target.starts_with('/') {
        return Err(STATUS_OBJECT_NAME_INVALID);
    }
    // An absolute target is still an NT file name. Validate its elements
    // before `resolve_object_path` lexically folds `.`/`..` or accepts the
    // Win32 extended-length prefix as an ordinary path.
    if target.starts_with('\\') {
        crate::nt_file_name_syntax::check(&target, false)
            .map_err(|status| if status == crate::nt_file_name_syntax::STATUS_OBJECT_PATH_SYNTAX_BAD {
                STATUS_OBJECT_NAME_INVALID
            } else { status })?;
    }
    Ok((target, trailing))
}
