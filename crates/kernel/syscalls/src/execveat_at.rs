// execveat(2) AT_* flag policy — Linux's `do_open_execat` (
// the EINVAL mask + `LOOKUP_NO_FOLLOW`), `SYSCALL_DEFINE5(execveat)`,
// `do_getname` (empty-path ENOENT) and `may_open` (
// the file-type ladder).
//
// NOT target-gated: `322_execveat.rs` carries `#![cfg(target_os =
// "oxide-kernel")]`, so a `#[cfg(test)]` block inside it never compiles. The
// flag ladder, the empty-path rule, the dirfd-base decision and the
// file-type verdict live here where hosted `cargo test` reaches them.

use alloc::string::String;
use syscall::errno::Errno;

/// `AT_*` execveat flag bits, fcntl UAPI code space.
pub const AT_SYMLINK_NOFOLLOW: u32 = 0x100;
pub const AT_EMPTY_PATH:       u32 = 0x1000;
pub const AT_EXECVE_CHECK:     u32 = 0x10000;
/// The complete set `do_open_execat` tolerates.
pub const AT_EXEC_VALID: u32 = AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH | AT_EXECVE_CHECK;

/// `AT_FDCWD`, re-stated here so the hosted
/// tests do not need the kernel-only `pathresolve` module.
pub const AT_FDCWD: i32 = -100;

/// `do_open_execat`'s first act, ahead of `do_file_open` — so an undefined
/// flag bit outranks the `EFAULT`/`ENOENT` a bad or empty pathname produces
/// (`do_file_open` only unwraps the `getname_uflags` error AFTER this check).
/// # C: O(1)
pub fn validate_flags(flags: u32) -> Result<(), Errno> {
    if flags & !AT_EXEC_VALID != 0 { return Err(Errno::Einval); }
    Ok(())
}

/// `getname_uflags` maps `AT_EMPTY_PATH` to `LOOKUP_EMPTY`; without it
/// `do_getname` turns the empty pathname into `ENOENT`.
/// # C: O(1)
pub fn empty_path_verdict(flags: u32) -> Result<(), Errno> {
    if flags & AT_EMPTY_PATH == 0 { return Err(Errno::Enoent); }
    Ok(())
}

/// Whether `dirfd` participates in resolving `raw`. `path_init` jumps straight
/// to the resolution root for an absolute pathname and never consults `dfd`,
/// and `AT_FDCWD` is the cwd the plain execve path already walks from — every
/// other combination MUST start at the dirfd.
/// # C: O(1)
pub fn needs_dirfd_base(dirfd: i32, raw: &str) -> bool {
    dirfd != AT_FDCWD && !raw.starts_with('/')
}

/// The exec target's file-type verdict from `may_open(..., MAY_EXEC, ...)`
///: a symlink reached with `LOOKUP_NO_FOLLOW` is `ELOOP`,
/// a directory or any non-regular file is `EACCES`, a regular file proceeds to
/// the DAC `inode_permission` test.
/// # C: O(1)
pub fn may_exec_file_type(ft: vfs::FileType) -> Result<(), Errno> {
    match ft {
        vfs::FileType::Symlink => Err(Errno::Eloop),
        vfs::FileType::Regular => Ok(()),
        _ => Err(Errno::Eacces),
    }
}

/// The name an exec records (`bprm->filename`, `AT_EXECFN`, a `#!` or
/// binfmt_misc interpreter's path argument): the caller's pathname when it
/// is absolute or relative to the cwd; `/dev/fd/N` for an empty path through
/// descriptor `N`; `/dev/fd/N/<pathname>` for a pathname relative to `N`.
/// # C: O(path)
pub fn exec_filename(dirfd: i32, raw: &str) -> String {
    use core::fmt::Write as _;
    if dirfd == AT_FDCWD || raw.starts_with('/') { return String::from(raw); }
    let mut name = String::from("/dev/fd/");
    let _ = write!(name, "{}", dirfd);
    if !raw.is_empty() { name.push('/'); name.push_str(raw); }
    name
}

/// Whether the recorded name dies with the exec: it was made from a
/// close-on-exec descriptor, so an interpreter handed the name could not
/// open it. # C: O(1)
pub fn exec_path_inaccessible(dirfd: i32, raw: &str, dirfd_cloexec: bool) -> bool {
    dirfd != AT_FDCWD && !raw.starts_with('/') && dirfd_cloexec
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_three_documented_flags_are_accepted() {
        assert_eq!(validate_flags(0), Ok(()));
        assert_eq!(validate_flags(AT_EMPTY_PATH), Ok(()));
        assert_eq!(validate_flags(AT_SYMLINK_NOFOLLOW), Ok(()));
        assert_eq!(validate_flags(AT_EXECVE_CHECK), Ok(()));
        assert_eq!(validate_flags(AT_EXEC_VALID), Ok(()));
    }

    #[test]
    fn any_other_bit_is_einval() {
        // AT_SYMLINK_FOLLOW (0x400) and AT_NO_AUTOMOUNT (0x800) are valid for
        // other *at() syscalls and rejected here.
        assert_eq!(validate_flags(0x400), Err(Errno::Einval));
        assert_eq!(validate_flags(0x800), Err(Errno::Einval));
        assert_eq!(validate_flags(AT_EMPTY_PATH | 0x1), Err(Errno::Einval));
        assert_eq!(validate_flags(0x8000_0000), Err(Errno::Einval));
    }

    #[test]
    fn an_empty_pathname_needs_at_empty_path() {
        assert_eq!(empty_path_verdict(0), Err(Errno::Enoent));
        assert_eq!(empty_path_verdict(AT_SYMLINK_NOFOLLOW), Err(Errno::Enoent));
        assert_eq!(empty_path_verdict(AT_EMPTY_PATH), Ok(()));
    }

    #[test]
    fn dirfd_is_the_base_only_for_a_relative_path_and_a_real_fd() {
        assert!(needs_dirfd_base(5, "rel/path"));
        assert!(needs_dirfd_base(5, "prog"));
        assert!(!needs_dirfd_base(5, "/abs/path"));
        assert!(!needs_dirfd_base(AT_FDCWD, "rel/path"));
        assert!(!needs_dirfd_base(AT_FDCWD, "/abs/path"));
    }

    #[test]
    fn the_file_type_ladder_matches_may_open() {
        assert_eq!(may_exec_file_type(vfs::FileType::Regular), Ok(()));
        assert_eq!(may_exec_file_type(vfs::FileType::Symlink), Err(Errno::Eloop));
        assert_eq!(may_exec_file_type(vfs::FileType::Directory), Err(Errno::Eacces));
        assert_eq!(may_exec_file_type(vfs::FileType::CharDev), Err(Errno::Eacces));
        assert_eq!(may_exec_file_type(vfs::FileType::BlockDev), Err(Errno::Eacces));
        assert_eq!(may_exec_file_type(vfs::FileType::Fifo), Err(Errno::Eacces));
        assert_eq!(may_exec_file_type(vfs::FileType::Socket), Err(Errno::Eacces));
    }

    #[test]
    fn the_recorded_name_is_the_dev_fd_spelling_for_a_descriptor_relative_exec() {
        assert_eq!(exec_filename(AT_FDCWD, "bin/x"), "bin/x");
        assert_eq!(exec_filename(3, "/usr/bin/x"), "/usr/bin/x");
        assert_eq!(exec_filename(3, ""), "/dev/fd/3");
        assert_eq!(exec_filename(1023, ""), "/dev/fd/1023");
        assert_eq!(exec_filename(5, "sub/prog"), "/dev/fd/5/sub/prog");
        assert_eq!(exec_filename(0, "./prog"), "/dev/fd/0/./prog");
    }

    #[test]
    fn only_a_descriptor_relative_name_through_a_cloexec_fd_is_inaccessible() {
        assert!(exec_path_inaccessible(5, "prog", true));
        assert!(exec_path_inaccessible(5, "", true));
        assert!(!exec_path_inaccessible(5, "prog", false));
        assert!(!exec_path_inaccessible(5, "/abs", true));
        assert!(!exec_path_inaccessible(AT_FDCWD, "prog", true));
    }
}
