//! `NtSetInformationFile` disposition, rename and hard-link classes.
//!
//! Order: the record length (`STATUS_INVALID_PARAMETER_3`), the handle and
//! the class's right, a file object, then the class's own admission:
//!
//! | class | refused with |
//! |---|---|
//! | disposition delete | any mapping of the file `CANNOT_DELETE`; a read-only regular file (no write mode bit, `IGNORE_READONLY_ATTRIBUTE` unset) `CANNOT_DELETE`; a non-empty directory `DIRECTORY_NOT_EMPTY`; anything else `INVALID_PARAMETER` |
//! | rename / link target | a name held by the same file: success (a link without replace `OBJECT_NAME_COLLISION`); another without replace `OBJECT_NAME_COLLISION`; a directory or special file, a read-only file (no `IGNORE_READONLY_ATTRIBUTE`), a file with an NT open: `ACCESS_DENIED` |
//! | link source | a directory `FILE_IS_A_DIRECTORY` |

pub(crate) const FILE_RENAME_INFORMATION: u32 = 10;
pub(crate) const FILE_LINK_INFORMATION: u32 = 11;
pub(crate) const FILE_DISPOSITION_INFORMATION: u32 = 13;
pub(crate) const FILE_DISPOSITION_INFORMATION_EX: u32 = 64;
pub(crate) const FILE_RENAME_INFORMATION_EX: u32 = 65;
pub(crate) const FILE_LINK_INFORMATION_EX: u32 = 72;

/// `FILE_RENAME_REPLACE_IF_EXISTS` / `FILE_LINK_REPLACE_IF_EXISTS`.
pub(crate) const REPLACE_IF_EXISTS: u32 = 0x0000_0001;
/// `FILE_RENAME_IGNORE_READONLY_ATTRIBUTE` / `FILE_LINK_IGNORE_READONLY_ATTRIBUTE`.
pub(crate) const IGNORE_READONLY_ATTRIBUTE: u32 = 0x0000_0040;
const DISPOSITION_DELETE: u32 = 0x0000_0001;
const DISPOSITION_IGNORE_READONLY: u32 = 0x0000_0010;

pub(crate) const STATUS_SUCCESS: u64 = 0;
pub(crate) const STATUS_INVALID_PARAMETER: u64 = 0xc000_000d;
pub(crate) const STATUS_INVALID_PARAMETER_3: u64 = 0xc000_00f1;
pub(crate) const STATUS_ACCESS_DENIED: u64 = 0xc000_0022;
pub(crate) const STATUS_OBJECT_NAME_COLLISION: u64 = 0xc000_0035;
pub(crate) const STATUS_CANNOT_DELETE: u64 = 0xc000_0121;
pub(crate) const STATUS_DIRECTORY_NOT_EMPTY: u64 = 0xc000_0101;
pub(crate) const STATUS_FILE_IS_A_DIRECTORY: u64 = 0xc000_00ba;

/// `FILE_DISPOSITION_INFORMATION` (one `BOOLEAN`), the `_EX` form (one
/// `ULONG`), and `FILE_RENAME_INFORMATION` / `FILE_LINK_INFORMATION`
/// (flags, root, length, one name character, padded).
const DISPOSITION_BYTES: u32 = 1;
const DISPOSITION_EX_BYTES: u32 = 4;
pub(crate) const NAME_RECORD_BYTES: u32 = 24;
/// Offsets of the root handle, the name length and the name in a rename or
/// link record.
pub(crate) const NAME_RECORD_ROOT: u64 = 8;
pub(crate) const NAME_RECORD_LENGTH: u64 = 16;
pub(crate) const NAME_RECORD_NAME: u64 = 20;

/// Whether this module answers `class`. # C: O(1)
pub(crate) const fn answers(class: u32) -> bool {
    matches!(class, FILE_RENAME_INFORMATION | FILE_LINK_INFORMATION | FILE_DISPOSITION_INFORMATION
        | FILE_DISPOSITION_INFORMATION_EX | FILE_RENAME_INFORMATION_EX | FILE_LINK_INFORMATION_EX)
}

/// The shortest record `class` accepts. # C: O(1)
pub(crate) const fn minimum_length(class: u32) -> u32 {
    match class {
        FILE_DISPOSITION_INFORMATION => DISPOSITION_BYTES,
        FILE_DISPOSITION_INFORMATION_EX => DISPOSITION_EX_BYTES,
        _ => NAME_RECORD_BYTES,
    }
}

/// Whether `class` makes a hard link rather than a rename. # C: O(1)
pub(crate) const fn is_link(class: u32) -> bool { matches!(class, FILE_LINK_INFORMATION | FILE_LINK_INFORMATION_EX) }

/// The flags a record's first word carries: the plain classes hold one
/// `BOOLEAN` (delete, or replace-if-exists), the `_EX` classes a flag word.
/// # C: O(1)
pub(crate) const fn record_flags(class: u32, word: u32) -> u32 {
    match class {
        FILE_DISPOSITION_INFORMATION | FILE_RENAME_INFORMATION | FILE_LINK_INFORMATION => if word as u8 != 0 { 1 } else { 0 },
        _ => word,
    }
}

/// What a file is, for the disposition rule.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) enum Kind { Regular { writable: bool }, Directory { empty: bool }, Special }

/// The status a delete disposition is refused with, or `None`. # C: O(1)
pub(crate) const fn disposition_status(flags: u32, mapped: bool, kind: Kind) -> Option<u64> {
    if flags & DISPOSITION_DELETE == 0 { return None; }
    if mapped { return Some(STATUS_CANNOT_DELETE); }
    match kind {
        Kind::Regular { writable } if !writable && flags & DISPOSITION_IGNORE_READONLY == 0 => Some(STATUS_CANNOT_DELETE),
        Kind::Regular { .. } => None,
        Kind::Directory { empty: false } => Some(STATUS_DIRECTORY_NOT_EMPTY),
        Kind::Directory { empty: true } => None,
        Kind::Special => Some(STATUS_INVALID_PARAMETER),
    }
}

/// The file a rename or link target name already holds.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) struct Target { pub same_file: bool, pub regular: bool, pub writable: bool, pub open: bool }

/// What a rename or link does about its target name.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) enum NameStep {
    /// Nothing to do: report this status.
    Done(u64),
    /// Move or link the name; remove the replaced target first when asked.
    Proceed { remove_target: bool },
}

/// Admission of a rename (`link == false`) or hard link onto a name `target`
/// holds (`None`: a free name). # C: O(1)
pub(crate) const fn name_step(link: bool, flags: u32, source_directory: bool, target: Option<Target>) -> NameStep {
    if link && source_directory { return NameStep::Done(STATUS_FILE_IS_A_DIRECTORY); }
    let Some(target) = target else { return NameStep::Proceed { remove_target: false } };
    let replace = flags & REPLACE_IF_EXISTS != 0;
    if target.same_file { return NameStep::Done(if link && !replace { STATUS_OBJECT_NAME_COLLISION } else { STATUS_SUCCESS }); }
    if !replace { return NameStep::Done(STATUS_OBJECT_NAME_COLLISION); }
    if !target.regular { return NameStep::Done(STATUS_ACCESS_DENIED); }
    if !target.writable && flags & IGNORE_READONLY_ATTRIBUTE == 0 { return NameStep::Done(STATUS_ACCESS_DENIED); }
    if target.open { return NameStep::Done(STATUS_ACCESS_DENIED); }
    NameStep::Proceed { remove_target: link || source_directory }
}

#[cfg(target_os = "oxide-kernel")]
#[path = "nt_file_disposition/kernel.rs"]
mod kernel;
#[cfg(target_os = "oxide-kernel")]
pub(crate) use kernel::set;

#[cfg(test)]
#[path = "tests/nt_file_disposition.rs"]
mod tests;
