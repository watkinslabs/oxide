//! NT file-create disposition decisions shared by the kernel adapter tests.

use vfs::Timespec64;

/// Four 16-byte identifiers in a FILE_OBJECTID_BUFFER.
pub(crate) const FILE_OBJECTID_BUFFER_SIZE: usize = 64;

/// Pack the file’s userspace st_dev and st_ino into the first identifier.
pub(crate) fn object_id_buffer(stat: &vfs::Kstat) -> [u8; FILE_OBJECTID_BUFFER_SIZE] {
    let mut out = [0; FILE_OBJECTID_BUFFER_SIZE];
    out[..8].copy_from_slice(&u64::from(stat.dev.raw()).to_le_bytes());
    out[8..16].copy_from_slice(&stat.ino.to_le_bytes());
    out
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) enum CreateDisposition {
    Supersede,
    Open,
    Create,
    OpenIf,
    Overwrite,
    OverwriteIf,
}

const FILE_DELETE_ON_CLOSE: u32 = 0x0000_1000;
const DELETE_ACCESS: u32 = 0x0001_0000;
const NT_FILETIME_EPOCH_SECONDS: i64 = 11_644_473_600;

const FILE_READ_DATA: u32 = 0x0001;
const FILE_WRITE_DATA: u32 = 0x0002;
const FILE_APPEND_DATA: u32 = 0x0004;
const FILE_READ_EA: u32 = 0x0008;
const FILE_WRITE_EA: u32 = 0x0010;
const FILE_READ_ATTRIBUTES: u32 = 0x0080;
const FILE_WRITE_ATTRIBUTES: u32 = 0x0100;
const FILE_GENERIC_READ: u32 = 0x0012_0089;
const FILE_GENERIC_WRITE: u32 = 0x0012_0116;
const FILE_GENERIC_EXECUTE: u32 = 0x0012_00a0;
const FILE_ALL_ACCESS: u32 = 0x001f_01ff;
const SYNCHRONIZE: u32 = 0x0010_0000;
const GENERIC_READ: u32 = 0x8000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;
const GENERIC_EXECUTE: u32 = 0x2000_0000;
const GENERIC_ALL: u32 = 0x1000_0000;
/// Ask for every right the object grants, resolved at handle creation.
const MAXIMUM_ALLOWED: u32 = 0x0200_0000;
const FILE_DIRECTORY_FILE: u32 = 0x0001;
#[cfg(test)]
const UNSUPPORTED_FILE_ACCESS: u32 = 0x0008;
const FILE_ATTRIBUTE_READONLY: u32 = vfs::FILE_ATTRIBUTE_READONLY;
const FILE_DIRECTORY_INFORMATION: u32 = 1;
const FILE_FULL_DIRECTORY_INFORMATION: u32 = 2;
const FILE_BOTH_DIRECTORY_INFORMATION: u32 = 3;
const FILE_NAMES_INFORMATION: u32 = 12;
const FILE_ID_BOTH_DIRECTORY_INFORMATION: u32 = 37;
const FILE_ID_FULL_DIRECTORY_INFORMATION: u32 = 38;
const FILE_ID_GLOBAL_TX_DIRECTORY_INFORMATION: u32 = 50;
const FILE_ID_EXTD_BOTH_DIRECTORY_INFORMATION: u32 = 63;
const FILE_WRITE_THROUGH: u32 = 0x0000_0002;
const FILE_SEQUENTIAL_ONLY: u32 = 0x0000_0004;
const FILE_NO_INTERMEDIATE_BUFFERING: u32 = 0x0000_0008;
const FILE_SYNCHRONOUS_IO_ALERT: u32 = 0x0000_0010;
const FILE_SYNCHRONOUS_IO_NONALERT: u32 = 0x0000_0020;
#[cfg(test)]
const FILE_NON_DIRECTORY_OPTION: u32 = 0x0000_0040;

/// What a create disposition makes when the name is missing: the directory
/// option asks for a directory (the mkdir owner), anything else a regular file.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) enum NtCreateNode { Directory, File }

/// # C: O(1)
pub(crate) const fn create_node(options: u32) -> NtCreateNode {
    if options & FILE_DIRECTORY_FILE != 0 { NtCreateNode::Directory } else { NtCreateNode::File }
}

/// Translate `FILE_ATTRIBUTE_READONLY` on a newly-created NT node into the
/// mode passed to the canonical VFS create owner. A file named `*.exe` or
/// `*.com` gains execute wherever it grants read: a program a Windows
/// process creates is one `execve(2)` runs (`31e§1`). # C: O(name)
pub(crate) fn creation_mode(file_attributes: u32, directory: bool, name: &str) -> u32 {
    let mode = if directory {
        if file_attributes & FILE_ATTRIBUTE_READONLY != 0 { 0o555 } else { 0o777 }
    } else if file_attributes & FILE_ATTRIBUTE_READONLY != 0 { 0o444 } else { 0o666 };
    if executable_name(name) { mode | ((mode & 0o444) >> 2) } else { mode }
}

/// Whether a file name carries a program extension (`.exe`, `.com`). # C: O(1)
pub(crate) fn executable_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    bytes.len() >= 4 && [b".exe".as_slice(), b".com"].iter().any(|ext| bytes[bytes.len() - 4..].eq_ignore_ascii_case(ext))
}

/// Return the open-option bits exposed by FileModeInformation; creation,
/// naming, and access options are intentionally absent from this result.
pub(crate) const fn file_mode_from_options(options: u32) -> u32 {
    options & (FILE_WRITE_THROUGH | FILE_SEQUENTIAL_ONLY
        | FILE_NO_INTERMEDIATE_BUFFERING | FILE_SYNCHRONOUS_IO_ALERT
        | FILE_SYNCHRONOUS_IO_NONALERT)
}

/// Byte offsets of one directory record class. `ea_size` carries the
/// reparse tag in the non-extended classes; `reparse_tag` is the extended
/// classes' own field; `short_name` is the alias length byte, the alias
/// follows two bytes later.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) struct DirectoryInfoLayout {
    pub(crate) header: usize,
    pub(crate) name_length: usize,
    pub(crate) name: usize,
    pub(crate) attributes: Option<usize>,
    pub(crate) ea_size: Option<usize>,
    pub(crate) file_id: Option<usize>,
    pub(crate) short_name: Option<usize>,
    pub(crate) reparse_tag: Option<usize>,
}

const fn dir_layout(header: usize, ea_size: Option<usize>, file_id: Option<usize>, short_name: Option<usize>) -> DirectoryInfoLayout {
    DirectoryInfoLayout { header, name_length: 60, name: header, attributes: Some(56), ea_size, file_id, short_name, reparse_tag: None }
}

/// Select the NT directory record layout consumed by the VFS emitter. # C: O(1)
pub(crate) const fn directory_info_layout(class: u32) -> Option<DirectoryInfoLayout> {
    match class {
        FILE_DIRECTORY_INFORMATION => Some(dir_layout(64, None, None, None)),
        FILE_FULL_DIRECTORY_INFORMATION => Some(dir_layout(68, Some(64), None, None)),
        FILE_BOTH_DIRECTORY_INFORMATION => Some(dir_layout(94, Some(64), None, Some(68))),
        FILE_NAMES_INFORMATION => Some(DirectoryInfoLayout { header: 12, name_length: 8, name: 12,
            attributes: None, ea_size: None, file_id: None, short_name: None, reparse_tag: None }),
        FILE_ID_BOTH_DIRECTORY_INFORMATION => Some(dir_layout(104, Some(64), Some(96), Some(68))),
        FILE_ID_FULL_DIRECTORY_INFORMATION => Some(dir_layout(80, Some(64), Some(72), None)),
        FILE_ID_GLOBAL_TX_DIRECTORY_INFORMATION => Some(dir_layout(92, None, Some(64), None)),
        FILE_ID_EXTD_BOTH_DIRECTORY_INFORMATION => Some(DirectoryInfoLayout { reparse_tag: Some(68), ..dir_layout(114, None, Some(72), Some(88)) }),
        _ => None,
    }
}

/// Attributes a create records beyond the type and write permission: the
/// hidden and system bits it was asked for.
const CREATE_KEPT_ATTRIBUTES: u32 = vfs::FILE_ATTRIBUTE_HIDDEN | vfs::FILE_ATTRIBUTE_SYSTEM;

/// Windows attribute word of a newly created file. # C: O(1)
pub(crate) const fn created_attribute_word(file_attributes: u32, directory: bool, readonly: bool) -> u32 {
    vfs::WindowsFileAttributes::initial(directory, readonly).raw() | (file_attributes & CREATE_KEPT_ATTRIBUTES)
}

/// NT creation time uses the VFS birth time when the owner stores one. A VFS
/// owner without birth time reports the modification time, matching NT's
/// Unix-backed fallback rather than exposing Linux change time as creation. # C: O(1)
pub(crate) const fn creation_time(stat: &vfs::Kstat) -> vfs::Timespec64 {
    match stat.btime { Some(time) => time, None => stat.mtime }
}

/// Read/write mode one NT open resolves to.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) enum NtOpenMode { ReadOnly, ReadWrite, WriteOnly, Append }

/// Specific access bits that make an NT open a writing one. Attribute and
/// extended-attribute writes count: a handle opened only for them still needs
/// a writable descriptor. Composite masks are never tested directly — every
/// one of them carries SYNCHRONIZE, which is not an access to the file.
const NT_WRITE_ACCESS: u32 = FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_ATTRIBUTES | FILE_WRITE_EA;
/// Specific access bits that make an NT open a reading one.
const NT_READ_ACCESS: u32 = FILE_READ_DATA | FILE_READ_ATTRIBUTES | FILE_READ_EA;

/// Replace the four generic rights with the file-specific rights they stand
/// for, which is what a file object's generic mapping does before any access
/// bit is examined. `MAXIMUM_ALLOWED` is not a data access: the descriptor an
/// open makes is chosen from the explicit rights alone, so a maximum-allowed
/// open reads through a read-only descriptor. # C: O(1)
pub(crate) const fn map_generic_access(desired: u32) -> u32 {
    let mut specific = desired & !(GENERIC_READ | GENERIC_WRITE | GENERIC_EXECUTE | GENERIC_ALL | MAXIMUM_ALLOWED);
    if desired & GENERIC_READ != 0 { specific |= FILE_GENERIC_READ; }
    if desired & GENERIC_WRITE != 0 { specific |= FILE_GENERIC_WRITE; }
    if desired & GENERIC_EXECUTE != 0 { specific |= FILE_GENERIC_EXECUTE; }
    if desired & GENERIC_ALL != 0 { specific |= FILE_ALL_ACCESS; }
    specific
}

/// Rights a new file or pipe-end handle is granted: the file generic mapping
/// applied to the request, plus SYNCHRONIZE. Storing an unmapped generic bit
/// would refuse every data access the caller asked for; a file carries no
/// security descriptor, so `MAXIMUM_ALLOWED` grants every file right. # C: O(1)
pub(crate) const fn granted_access(desired: u32) -> u32 {
    let desired = if desired & MAXIMUM_ALLOWED != 0 { GENERIC_ALL } else { desired };
    map_generic_access(desired) & !RESERVED_HANDLE_BITS | SYNCHRONIZE
}
/// Bits of an access word the handle table keeps for its own flags.
const RESERVED_HANDLE_BITS: u32 = 0x0c00_0000;

/// The mode one NT open resolves to.
///
/// An access mask never decides whether an open is permitted, only what the
/// descriptor must allow: a mask carrying no data access at all — a traverse
/// of a directory, an execute of a file, a metadata query — opens read-only.
/// Write access is dropped for a directory open, which cannot be writable,
/// and for a directory reached without the directory option, where a writable
/// open would fail on a name that is perfectly readable.
/// # C: O(1)
pub(crate) const fn open_mode(desired: u32, options: u32, is_directory: bool) -> NtOpenMode {
    let access = map_generic_access(desired);
    let wants_write = access & NT_WRITE_ACCESS != 0
        && options & FILE_DIRECTORY_FILE == 0 && !is_directory;
    if !wants_write { return NtOpenMode::ReadOnly; }
    // Append-only is a write descriptor shape. A handle that also carries
    // FILE_READ_DATA must remain readable while its writes seek to EOF.
    if access & FILE_APPEND_DATA != 0 && access & FILE_WRITE_DATA == 0
        && access & NT_READ_ACCESS == 0 { return NtOpenMode::Append; }
    if access & NT_READ_ACCESS != 0 { NtOpenMode::ReadWrite } else { NtOpenMode::WriteOnly }
}

impl CreateDisposition {
    pub(crate) const fn decode(value: u32) -> Option<Self> {
        match value {
            0 => Some(Self::Supersede), 1 => Some(Self::Open), 2 => Some(Self::Create),
            3 => Some(Self::OpenIf), 4 => Some(Self::Overwrite), 5 => Some(Self::OverwriteIf),
            _ => None,
        }
    }
    pub(crate) const fn allows_missing(self) -> bool {
        matches!(self, Self::Supersede | Self::Create | Self::OpenIf | Self::OverwriteIf)
    }
    pub(crate) const fn rejects_existing(self) -> bool { matches!(self, Self::Create) }
    pub(crate) const fn truncates_existing(self) -> bool {
        matches!(self, Self::Supersede | Self::Overwrite | Self::OverwriteIf)
    }
}

pub(crate) const fn delete_on_close_access_valid(options: u32, desired: u32) -> bool {
    options & FILE_DELETE_ON_CLOSE == 0 || desired & DELETE_ACCESS != 0
}

/// Admit the open before any create, truncate, or share-state mutation. The
/// result is the deferred-delete state for the file object. # C: O(1)
pub(crate) const fn delete_on_close_admission(options: u32, desired: u32) -> Option<bool> {
    if !delete_on_close_access_valid(options, desired) { None }
    else { Some(options & FILE_DELETE_ON_CLOSE != 0) }
}

/// A delete-on-close open of an existing file whose mode grants no write
/// is refused (`STATUS_CANNOT_DELETE`); a disposition that may create
/// is not judged. # C: O(1)
pub(crate) const fn delete_on_close_read_only(may_create: bool, mode: u32) -> bool { !may_create && mode & 0o222 == 0 }

/// Handle access `NtSetInformationFile` demands for one information class.
/// Moving the file pointer needs no right at all: a handle opened for reading
/// alone seeks with `SetFilePointerEx`. Basic information needs none either:
/// `SetFileAttributesW` opens with `SYNCHRONIZE` alone. Renaming and
/// disposition are delete operations; pipe modes are attributes. # C: O(1)
pub(crate) const fn set_information_access(class: u32) -> u32 {
    match class {
        SET_INFO_BASIC => 0,
        // Judged per end by `pipe_information_access` once the end is known.
        SET_INFO_PIPE => 0,
        SET_INFO_RENAME | SET_INFO_DISPOSITION | SET_INFO_RENAME_EX | SET_INFO_DISPOSITION_EX => SET_ACCESS_DELETE,
        // A hard link needs no right on the linked file.
        SET_INFO_LINK | SET_INFO_LINK_EX => 0,
        SET_INFO_POSITION => 0,
        SET_INFO_VALID_DATA_LENGTH => SET_ACCESS_WRITE_DATA,
        SET_INFO_IO_PRIORITY_HINT => SET_ACCESS_WRITE_DATA,
        _ => SET_ACCESS_WRITE_DATA,
    }
}

/// Status of `FileIoPriorityHintInformation`: valid hints are accepted but
/// do not change the Unix scheduler's owner; the class is an advisory NT
/// attribute on this filesystem-backed handle. # C: O(1)
pub(crate) const fn io_priority_hint_status(length: u32, hint: u32) -> u64 {
    if length < 4 { crate::nt_dispatch::STATUS_INFO_LENGTH_MISMATCH }
    else if hint >= IO_PRIORITY_HINT_MAXIMUM { crate::nt_file_status::STATUS_INVALID_PARAMETER }
    else { 0 }
}
/// The attribute word a `FileBasicInformation` set stores, as the
/// reference derives a file's attributes: a file is always archive, a
/// directory always a directory; read-only holds for a file only; hidden and
/// system are kept; every other bit (`FILE_ATTRIBUTE_NORMAL`, `TEMPORARY`,
/// ...) is dropped, so no value is refused. 0 leaves the attributes
/// unchanged. # C: O(1)
pub(crate) const fn basic_attribute_word(raw: u32, is_directory: bool) -> u32 {
    if raw == 0 { return 0; }
    let kept = raw & (ATTRIBUTE_HIDDEN | ATTRIBUTE_SYSTEM);
    if is_directory { ATTRIBUTE_DIRECTORY | kept } else { ATTRIBUTE_ARCHIVE | kept | (raw & ATTRIBUTE_READONLY) }
}
/// The permission bits a `FileBasicInformation` set leaves on the file, as
/// the reference derives them: read-only clears every write bit of a file
/// (a directory keeps its mode); otherwise the owner may read and write, and
/// write follows read for group and others, within the umask. # C: O(1)
pub(crate) const fn basic_attribute_mode(mode: u32, attributes: u32, is_directory: bool, umask: u32) -> u32 {
    let perm = mode & 0o7777;
    if attributes & ATTRIBUTE_READONLY != 0 {
        if is_directory { perm } else { perm & !0o222 }
    } else {
        perm | ((0o600 | ((perm & 0o044) >> 1)) & !umask)
    }
}
const ATTRIBUTE_READONLY: u32 = 0x0001;
const ATTRIBUTE_HIDDEN: u32 = 0x0002;
const ATTRIBUTE_SYSTEM: u32 = 0x0004;
const ATTRIBUTE_DIRECTORY: u32 = 0x0010;
const ATTRIBUTE_ARCHIVE: u32 = 0x0020;

/// Handle access `FilePipeInformation` demands of one pipe end: the server
/// end's modes are its attributes; a client end sets its own read and
/// completion modes with any handle. # C: O(1)
pub(crate) const fn pipe_information_access(server: bool) -> u32 { if server { SET_ACCESS_WRITE_ATTRIBUTES } else { 0 } }
const SET_INFO_BASIC: u32 = 4;
const SET_INFO_LINK: u32 = 11;
const SET_INFO_DISPOSITION_EX: u32 = 64;
const SET_INFO_RENAME_EX: u32 = 65;
const SET_INFO_LINK_EX: u32 = 72;
const SET_INFO_RENAME: u32 = 10;
const SET_INFO_DISPOSITION: u32 = 13;
const SET_INFO_POSITION: u32 = 14;
const SET_INFO_PIPE: u32 = 23;
const SET_INFO_VALID_DATA_LENGTH: u32 = 39;
const SET_INFO_IO_PRIORITY_HINT: u32 = 43;
const IO_PRIORITY_HINT_MAXIMUM: u32 = 3;
const SET_ACCESS_WRITE_DATA: u32 = 0x0002;
const SET_ACCESS_WRITE_ATTRIBUTES: u32 = 0x0100;
const SET_ACCESS_DELETE: u32 = 0x0001_0000;

/// Decode a Windows FILETIME field for `FileBasicInformation`. Zero and
/// `-1` are the NT leave-unchanged values; every other value is a positive
/// count of 100-ns intervals since 1601 and is converted to the VFS's signed
/// `timespec64` owner without narrowing through nanoseconds. # C: O(1)
pub(crate) const fn filetime_to_timespec(value: i64) -> Option<Timespec64> {
    if value == 0 || value == -1 || value < 0 { return None; }
    let ticks = value as u64;
    let seconds = ticks / 10_000_000;
    let nanos = (ticks % 10_000_000) * 100;
    if seconds < NT_FILETIME_EPOCH_SECONDS as u64 { return None; }
    Some(Timespec64::new((seconds - NT_FILETIME_EPOCH_SECONDS as u64) as i64, nanos as u32))
}

/// The times a `FileBasicInformation` set applies: last access and last
/// write. A creation or change time is accepted and not stored (the VFS has
/// no settable birth time); refusing it fails every `SetFileTime` that names
/// a creation time, an installer's cabinet extraction among them. # C: O(1)
pub(crate) const fn basic_set_times(_creation: i64, atime: i64, mtime: i64, _change: i64) -> (Option<Timespec64>, Option<Timespec64>) {
    (filetime_to_timespec(atime), filetime_to_timespec(mtime))
}

// Standalone path-inclusion tests compile this policy owner without the NT
// call sites that consume the shared mapper.
#[allow(unused_imports)]
pub(crate) use crate::nt_file_status::status_from_errno;

const STATUS_CANCEL_NOT_FOUND: u64 = 0xc000_0225;

/// Status of `NtCancelIoFile` (`ex` false) or `NtCancelIoFileEx`: only the
/// process-wide form reports that nothing matched, whatever status block it
/// named. # C: O(1)
pub(crate) const fn cancel_status(ex: bool, any_cancelled: bool) -> u64 { if ex && !any_cancelled { STATUS_CANCEL_NOT_FOUND } else { 0 } }

/// Handle access a control code demands: its required-access field (bits
/// 14-15) read as `FILE_READ_DATA` / `FILE_WRITE_DATA`. # C: O(1)
pub(crate) const fn ioctl_access(code: u32) -> u32 { (code >> 14) & (FILE_READ_DATA | FILE_WRITE_DATA) }

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn a_control_code_names_the_data_access_it_needs() {
        assert_eq!(ioctl_access(0x0011_400c), FILE_READ_DATA, "FSCTL_PIPE_PEEK reads");
        assert_eq!(ioctl_access(0x0011_c017), FILE_READ_DATA | FILE_WRITE_DATA, "FSCTL_PIPE_TRANSCEIVE reads and writes");
        assert_eq!(ioctl_access(0x0011_0008), 0, "FSCTL_PIPE_LISTEN needs no data access");
    }
    #[test]
    fn only_the_process_wide_cancel_reports_nothing_found() {
        assert_eq!(cancel_status(true, false), 0xc000_0225, "a null status block still finds nothing");
        assert_eq!(cancel_status(true, true), 0);
        assert_eq!(cancel_status(false, false), 0, "the thread form never reports nothing found");
    }
    #[test]
    fn directory_option_creates_a_directory_and_nothing_else_does() {
        // CreateDirectoryW is NtCreateFile(FILE_CREATE, FILE_DIRECTORY_FILE |
        // FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_FOR_BACKUP_INTENT).
        assert_eq!(create_node(0x0000_0001 | 0x0000_0020 | 0x0000_4000), NtCreateNode::Directory);
        assert_eq!(create_node(0x0000_0040 | 0x0000_0020), NtCreateNode::File);
        assert_eq!(create_node(0), NtCreateNode::File);
    }
    #[test]
    fn object_id_buffer_preserves_volume_and_inode_widths() {
        let stat = vfs::Kstat { dev: vfs::Devt::new(259, 0x345), ino: 0x0102_0304_0506_0708,
                                ..Default::default() };
        let out = super::object_id_buffer(&stat);
        assert_eq!(&out[..16], &[0x45, 0x03, 0x31, 0x00, 0, 0, 0, 0,
                                 8, 7, 6, 5, 4, 3, 2, 1]);
        assert_eq!(&out[16..], &[0; 48]);
    }

    #[test]
    fn accepts_the_six_nt_create_dispositions() {
        for value in 0..=5 { assert!(CreateDisposition::decode(value).is_some()); }
        assert!(CreateDisposition::decode(6).is_none());
    }
    #[test]
    fn disposition_matrix_preserves_create_and_overwrite_semantics() {
        assert!(CreateDisposition::decode(2).unwrap().rejects_existing());
        assert!(!CreateDisposition::decode(1).unwrap().allows_missing());
        assert!(CreateDisposition::decode(3).unwrap().allows_missing());
        assert!(CreateDisposition::decode(4).unwrap().truncates_existing());
        assert!(CreateDisposition::decode(5).unwrap().truncates_existing());
        assert!(!CreateDisposition::decode(3).unwrap().truncates_existing());
    }

    #[test]
    fn delete_on_close_requires_delete_access() {
        assert!(delete_on_close_access_valid(0, 0));
        assert!(!delete_on_close_access_valid(FILE_DELETE_ON_CLOSE, 0));
        assert!(delete_on_close_access_valid(FILE_DELETE_ON_CLOSE, DELETE_ACCESS));
    }

    #[test]
    fn delete_on_close_admission_is_side_effect_free_and_reports_arming() {
        assert_eq!(delete_on_close_admission(0, 0), Some(false));
        assert_eq!(delete_on_close_admission(FILE_DELETE_ON_CLOSE, DELETE_ACCESS), Some(true));
        assert_eq!(delete_on_close_admission(FILE_DELETE_ON_CLOSE, 0), None);
    }

    /// A read-only handle (GENERIC_READ maps to READ_DATA | READ_ATTRIBUTES |
    /// READ_EA | SYNCHRONIZE) must still seek: the CRT's `_fseeki64(SEEK_END)`
    /// on an `rb` stream is FileStandardInformation then a position set.
    #[test]
    fn set_information_access_per_class() {
        const READ_ONLY: u32 = 0x0012_0089;
        assert_eq!(set_information_access(14), 0, "position");
        assert_eq!(READ_ONLY & set_information_access(14), set_information_access(14));
        assert_eq!(set_information_access(4), 0, "basic: SetFileAttributesW holds SYNCHRONIZE alone");
        assert_eq!(set_information_access(23), 0, "pipe: judged per end");
        assert_eq!(pipe_information_access(true), 0x0100, "pipe server end");
        assert_eq!(pipe_information_access(false), 0, "pipe client end");
        assert_eq!(set_information_access(10), 0x0001_0000, "rename");
        assert_eq!(set_information_access(13), 0x0001_0000, "disposition");
        assert_eq!(set_information_access(20), 0x0002, "end of file");
        assert_eq!(set_information_access(19), 0x0002, "allocation");
        assert_eq!(set_information_access(39), 0x0002, "valid data length");
        assert_ne!(READ_ONLY & set_information_access(20), set_information_access(20));
    }

    #[test]
    fn io_priority_hint_accepts_valid_advisory_values_and_rejects_bounds() {
        assert_eq!(io_priority_hint_status(4, 0), 0);
        assert_eq!(io_priority_hint_status(4, 2), 0);
        assert_eq!(io_priority_hint_status(4, 3), crate::nt_file_status::STATUS_INVALID_PARAMETER);
        assert_eq!(io_priority_hint_status(3, 0), crate::nt_dispatch::STATUS_INFO_LENGTH_MISMATCH);
    }

    #[test]
    fn basic_attributes_set_the_mode_as_the_reference_does() {
        assert_eq!(basic_attribute_mode(0o100644, 0x01, false, 0o022), 0o444, "read-only clears every write bit");
        assert_eq!(basic_attribute_mode(0o040755, 0x01, true, 0o022), 0o755, "a directory keeps its mode");
        assert_eq!(basic_attribute_mode(0o100444, 0x80, false, 0o022), 0o644, "writable within the umask");
        assert_eq!(basic_attribute_mode(0o100444, 0x80, false, 0o002), 0o664, "write follows read for the group");
        assert_eq!(basic_attribute_mode(0o100400, 0x20, false, 0o022), 0o600);
    }

    #[test]
    fn basic_attributes_drop_what_the_inode_word_does_not_carry() {
        assert_eq!(basic_attribute_word(0x80, false), 0x20, "FILE_ATTRIBUTE_NORMAL alone: an archive file");
        assert_eq!(basic_attribute_word(0x81, false), 0x21, "NORMAL with READONLY");
        assert_eq!(basic_attribute_word(0x81, true), 0x10, "a directory is never read-only");
        assert_eq!(basic_attribute_word(0x10 | 0x02, false), 0x22, "the directory bit follows the type");
        assert_eq!(basic_attribute_word(0x06, true), 0x16, "hidden and system are kept");
        assert_eq!(basic_attribute_word(0, false), 0, "zero changes nothing");
        assert_eq!(basic_attribute_word(0x100, false), 0x20, "TEMPORARY is not stored");
    }

    #[test]
    fn a_read_only_file_refuses_delete_on_close_unless_the_open_may_create() {
        assert!(delete_on_close_read_only(false, 0o444));
        assert!(!delete_on_close_read_only(false, 0o644));
        assert!(!delete_on_close_read_only(true, 0o444), "a creating disposition is not judged");
    }

    #[test]
    fn filetime_decoder_preserves_subsecond_and_unchanged_values() {
        assert_eq!(filetime_to_timespec(0), None);
        assert_eq!(filetime_to_timespec(-1), None);
        assert_eq!(filetime_to_timespec(116444736000000001),
            Some(Timespec64::new(0, 100)));
        assert_eq!(filetime_to_timespec(116444735999999999), None);
    }

    #[test]
    fn file_basic_accepts_creation_and_change_times_and_applies_access_and_write() {
        const T: i64 = 116444736000000000 + 10_000_000;
        let one = Some(Timespec64::new(1, 0));
        assert_eq!(basic_set_times(T, 0, T, 0), (None, one), "SetFileTime(creation, NULL, write)");
        assert_eq!(basic_set_times(T, T, T, T), (one, one));
        assert_eq!(basic_set_times(-1, -1, 0, -1), (None, None), "leave-unchanged values change nothing");
    }

    /// The runtime opens its working directory for traverse alone and opens a
    /// module for execute alone. Neither carries a data-access bit, and both
    /// are ordinary read-only opens; refusing them fails process startup.
    #[test]
    fn an_access_mask_without_data_bits_opens_read_only_rather_than_being_refused() {
        const FILE_TRAVERSE: u32 = 0x0020;
        const FILE_EXECUTE: u32 = 0x0020;
        const SYNCHRONIZE: u32 = 0x0010_0000;
        assert_eq!(open_mode(SYNCHRONIZE | FILE_TRAVERSE, FILE_DIRECTORY_FILE, true), NtOpenMode::ReadOnly);
        assert_eq!(open_mode(SYNCHRONIZE | FILE_EXECUTE, 0, false), NtOpenMode::ReadOnly);
        assert_eq!(open_mode(0, 0, false), NtOpenMode::ReadOnly);
        assert_eq!(open_mode(DELETE_ACCESS, 0, false), NtOpenMode::ReadOnly);
        assert_eq!(open_mode(UNSUPPORTED_FILE_ACCESS, 0, false), NtOpenMode::ReadOnly);
        assert_eq!(open_mode(GENERIC_READ | SYNCHRONIZE, 0, false), NtOpenMode::ReadOnly);
        // A composite mask must not make an open writable through SYNCHRONIZE
        // or READ_CONTROL, which every one of them carries.
        assert_eq!(map_generic_access(GENERIC_READ) & NT_WRITE_ACCESS, 0);
        assert_eq!(open_mode(FILE_GENERIC_READ, 0, false), NtOpenMode::ReadOnly);
        assert_eq!(open_mode(FILE_GENERIC_EXECUTE, 0, false), NtOpenMode::ReadOnly);
    }

    #[test]
    fn a_generic_write_open_grants_the_data_write_right() {
        // CreateFileW(GENERIC_WRITE) as a CRT write-only open issues it; the
        // handle must then admit NtWriteFile and NtSetInformationFile.
        let granted = granted_access(GENERIC_WRITE | SYNCHRONIZE | FILE_READ_ATTRIBUTES);
        assert_eq!(granted & FILE_WRITE_DATA, FILE_WRITE_DATA);
        assert_eq!(granted & FILE_WRITE_ATTRIBUTES, FILE_WRITE_ATTRIBUTES);
        assert_eq!(granted & (GENERIC_READ | GENERIC_WRITE | GENERIC_EXECUTE | GENERIC_ALL), 0);
        assert_eq!(granted_access(GENERIC_READ) & (FILE_READ_DATA | SYNCHRONIZE), FILE_READ_DATA | SYNCHRONIZE);
        assert_eq!(granted_access(FILE_READ_DATA), FILE_READ_DATA | SYNCHRONIZE);
    }

    #[test]
    fn a_maximum_allowed_open_is_granted_every_file_right() {
        // NtCreateFile(MAXIMUM_ALLOWED): the object has no descriptor, so the
        // handle records the type's full mask and admits read, write, query.
        let maximum = MAXIMUM_ALLOWED;
        assert_eq!(granted_access(maximum), FILE_ALL_ACCESS | SYNCHRONIZE);
        assert_eq!(granted_access(maximum | FILE_READ_DATA) & MAXIMUM_ALLOWED, 0);
        // The descriptor is still chosen from the explicit rights alone.
        assert_eq!(open_mode(maximum, 0, false), NtOpenMode::ReadOnly);
        assert_eq!(open_mode(maximum | FILE_GENERIC_WRITE, 0, false), NtOpenMode::WriteOnly);
    }

    #[test]
    fn generic_rights_map_to_the_file_specific_rights_they_stand_for() {
        assert_eq!(map_generic_access(GENERIC_READ), FILE_GENERIC_READ);
        assert_eq!(map_generic_access(GENERIC_WRITE), FILE_GENERIC_WRITE);
        assert_eq!(map_generic_access(GENERIC_EXECUTE), FILE_GENERIC_EXECUTE);
        assert_eq!(map_generic_access(GENERIC_ALL), FILE_ALL_ACCESS);
        // No generic bit survives the mapping, and specific bits are kept.
        assert_eq!(map_generic_access(GENERIC_READ | FILE_WRITE_DATA),
            FILE_GENERIC_READ | FILE_WRITE_DATA);
        assert_eq!(map_generic_access(GENERIC_ALL) & (GENERIC_READ | GENERIC_WRITE | GENERIC_EXECUTE | GENERIC_ALL), 0);
    }

    #[test]
    fn write_access_selects_the_descriptor_mode_and_never_applies_to_a_directory() {
        assert_eq!(open_mode(FILE_WRITE_DATA, 0, false), NtOpenMode::WriteOnly);
        assert_eq!(open_mode(FILE_READ_DATA | FILE_WRITE_DATA, 0, false), NtOpenMode::ReadWrite);
        assert_eq!(open_mode(FILE_APPEND_DATA, 0, false), NtOpenMode::Append);
        assert_eq!(open_mode(FILE_READ_DATA | FILE_APPEND_DATA, 0, false), NtOpenMode::ReadWrite);
        assert_eq!(open_mode(FILE_APPEND_DATA | FILE_WRITE_DATA, 0, false), NtOpenMode::WriteOnly);
        // Attribute and extended-attribute writes need a writable descriptor.
        assert_eq!(open_mode(FILE_WRITE_ATTRIBUTES, 0, false), NtOpenMode::WriteOnly);
        assert_eq!(open_mode(FILE_WRITE_EA | FILE_READ_DATA, 0, false), NtOpenMode::ReadWrite);
        // A directory is never opened writable, whether it is named as one or
        // simply turns out to be one.
        assert_eq!(open_mode(FILE_WRITE_DATA, FILE_DIRECTORY_FILE, false), NtOpenMode::ReadOnly);
        assert_eq!(open_mode(GENERIC_WRITE, 0, true), NtOpenMode::ReadOnly);
    }

    #[test]
    fn basic_information_translation_preserves_vfs_birth_fallback() {
        let stat = vfs::Kstat { mode: 0o100_444, mtime: vfs::Timespec64::from_secs(22),
            ctime: vfs::Timespec64::from_secs(99), ..Default::default() };
        assert_eq!(creation_time(&stat), vfs::Timespec64::from_secs(22));
    }

    /// A create keeps hidden and system; read-only follows the mode and
    /// other bits are not recorded.
    #[test]
    fn created_files_keep_hidden_and_system() {
        use vfs::{FILE_ATTRIBUTE_ARCHIVE as A, FILE_ATTRIBUTE_DIRECTORY as D, FILE_ATTRIBUTE_HIDDEN as H, FILE_ATTRIBUTE_SYSTEM as S};
        assert_eq!(created_attribute_word(H, false, false), A | H);
        assert_eq!(created_attribute_word(S | 0x80, false, false), A | S);
        assert_eq!(created_attribute_word(H, true, false), D | H);
        assert_eq!(created_attribute_word(0x80, false, true), A | FILE_ATTRIBUTE_READONLY);
    }

    #[test]
    fn directory_layout_exposes_file_id_both_record() {
        let layout = directory_info_layout(FILE_ID_BOTH_DIRECTORY_INFORMATION).unwrap();
        assert_eq!(layout.header, 104);
        assert_eq!(layout.name, 104);
        assert_eq!(layout.file_id, Some(96));
        assert_eq!(directory_info_layout(36), None);
    }

    #[test]
    fn readonly_creation_removes_all_write_bits() {
        assert_eq!(creation_mode(FILE_ATTRIBUTE_READONLY, false, "a"), 0o444);
        assert_eq!(creation_mode(FILE_ATTRIBUTE_READONLY, true, "d"), 0o555);
        assert_eq!(creation_mode(0, false, "a.txt"), 0o666);
        assert_eq!(creation_mode(0, true, "dir"), 0o777);
        assert_eq!(creation_mode(0, false, "Setup.EXE"), 0o777);
        assert_eq!(creation_mode(0, false, "x.com"), 0o777);
        assert_eq!(creation_mode(FILE_ATTRIBUTE_READONLY, false, "x.exe"), 0o555);
        assert_eq!(creation_mode(0, false, "x.exe.txt"), 0o666);
        assert_eq!(creation_mode(0, false, "exe"), 0o666);
    }

    #[test]
    fn file_mode_reports_only_windows_mode_options() {
        let mode = file_mode_from_options(FILE_WRITE_THROUGH | FILE_SEQUENTIAL_ONLY
            | FILE_NO_INTERMEDIATE_BUFFERING | FILE_SYNCHRONOUS_IO_ALERT
            | FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_OPTION);
        assert_eq!(mode, 0x3e);
    }

}
